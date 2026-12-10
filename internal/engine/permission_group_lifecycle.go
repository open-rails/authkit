package engine

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/open-rails/authkit/iam"
	"github.com/open-rails/authkit/internal/db"
	"github.com/open-rails/authkit/internal/errmodel"
	"github.com/open-rails/authkit/internal/ident"
	"github.com/open-rails/authkit/internal/ops"
	"github.com/open-rails/authkit/internal/tenancy"
)

// lockPermissionGroup is the shared lifecycle lock. The caller supplies a
// transaction and takes this lock before role definitions, grants or invite
// rows; subsequent statements then observe the state after any waited writer.
func lockPermissionGroup(ctx context.Context, q db.DBTX, groupID string) error {
	_, err := db.New(q).PermissionGroupLiveForUpdate(ctx, groupID)
	if errors.Is(err, pgx.ErrNoRows) {
		return iam.ErrGroupNotFound
	}
	return err
}

// Group lifecycle: host operations. The host app owns the entity a group
// guards (a channel), so it decides who may make or remove one. ops.InTx
// runs them in the host's own transaction (withAuthorityMutationIn).

// CreateGroup creates a group of a declared persona. ng.Owner, when set, must
// be a live account; it is seeded with the owner role. With ng.ID, creating
// an existing live group of the same persona returns it unchanged; a deleted
// group or another persona under that id is iam.ErrGroupConflict.
func (s *Engine) CreateGroup(ctx context.Context, ng iam.NewGroup, opts ...ops.Option) (iam.Group, error) {
	host, err := hostTx("CreateGroup", opts)
	if err != nil {
		return iam.Group{}, err
	}
	persona := ng.Persona
	if _, ok := s.groupSchemaOrDefault().Persona(persona); !ok || persona == iam.RootPersona() {
		return iam.Group{}, fmt.Errorf("unknown group persona %q: %w", persona, iam.ErrUnknownGroupPersona)
	}
	tenant := ng.TenantID
	if tenant.IsZero() {
		tenant, err = s.tenantID(ctx)
		if err != nil {
			return iam.Group{}, err
		}
	} else if selected, present := tenancy.From(ctx); present && selected != tenant {
		return iam.Group{}, iam.ErrTenantMismatch
	}
	if _, err := s.Tenant(ctx, tenant); err != nil {
		return iam.Group{}, err
	}
	id := strings.TrimSpace(ng.ID)
	if id != "" {
		var ok bool
		if id, ok = canonicalUUID(id); !ok {
			return iam.Group{}, errmodel.E(errmodel.CodeInvalidRequest, errmodel.WithParam("id"))
		}
	}
	var owner *iam.Subject
	if ng.Owner != nil {
		o := iam.Subject{Kind: ng.Owner.Kind, ID: strings.TrimSpace(ng.Owner.ID)}
		if err := validSubject(o); err != nil {
			return iam.Group{}, err
		}
		o.ID, _ = canonicalUUID(o.ID)
		owner = &o
	}
	var out iam.Group
	err = s.withAuthorityMutationIn(ctx, iam.SystemIdentity(), host, func(st *permissionGroupStore) error {
		if id != "" {
			existing, err := db.New(st.q).AuthorityGroupState(ctx, id)
			switch {
			case err == nil && existing.DeletedAt == nil && existing.Persona == persona.String() && existing.TenantID != nil && *existing.TenantID == tenant.String():
				out = publicGroup(existing)
				return nil
			case err == nil:
				return iam.ErrGroupConflict
			case !errors.Is(err, pgx.ErrNoRows):
				return err
			}
		}
		if owner != nil {
			if err := s.requireLiveOwner(ctx, st, *owner); err != nil {
				return err
			}
		}
		gid, err := st.CreateGroup(ctx, id, persona, tenant)
		if err != nil {
			return err
		}
		if owner != nil {
			if err := s.requireMFAForRoleAssignment(ctx, st.q, gid, persona, *owner, persona.OwnerRole()); err != nil {
				return err
			}
			if err := st.AssignRole(ctx, gid, *owner, persona.OwnerRole()); err != nil {
				return err
			}
		}
		out, err = st.groupByID(ctx, gid)
		return err
	})
	return out, err
}

// requireLiveOwner refuses a first owner that could not act: an unknown
// account, or a banned or deleted one.
func (s *Engine) requireLiveOwner(ctx context.Context, st *permissionGroupStore, owner iam.Subject) error {
	if owner.Kind == iam.SubjectKindUser {
		exists, err := db.New(st.q).UserExists(ctx, owner.ID)
		if err != nil {
			return err
		}
		if !exists {
			return iam.ErrUserNotFound
		}
	}
	live, err := subjectUsable(ctx, st.q, owner)
	if err == nil && !live {
		err = iam.ErrInsufficientAuthority
	}
	return err
}

// groupCredentialIdentifiers collects all remote application issuers and group
// OAuth client IDs owned by gid so callers can evict cached verification keys
// once the group deletion or purge commits.
func groupCredentialIdentifiers(ctx context.Context, q db.DBTX, gid string) (issuers, clientIDs []string, err error) {
	queries := db.New(q)
	const pageSize int64 = 1000
	var after *string
	for {
		apps, err := queries.RemoteApplicationsByGroup(ctx, db.RemoteApplicationsByGroupParams{
			PermissionGroupID: gid,
			AfterID:           after,
			MaxRows:           pageSize,
		})
		if err != nil {
			return nil, nil, err
		}
		for _, app := range apps {
			issuers = append(issuers, app.Issuer)
		}
		if int64(len(apps)) < pageSize {
			break
		}
		last := apps[len(apps)-1].ID
		after = &last
	}
	clients, err := queries.GroupOAuthClientsByGroup(ctx, gid)
	if err != nil {
		return nil, nil, err
	}
	for _, c := range clients {
		clientIDs = append(clientIDs, c.ClientID)
	}
	return issuers, clientIDs, nil
}

func (s *Engine) evictGroupCredentials(issuers, clientIDs []string) {
	for _, iss := range issuers {
		s.evictIssuerKeys(iss)
	}
	for _, cid := range clientIDs {
		s.evictClientAssertion(cid)
	}
}

// DeleteGroup soft-deletes a group: it stops resolving and granting, while
// its rows stay until PurgeGroup. Deleting a deleted group is a no-op; the
// root group cannot be deleted. In a tenant view, another tenant's group is
// ErrGroupNotFound.
func (s *Engine) DeleteGroup(ctx context.Context, ref iam.GroupRef, opts ...ops.Option) error {
	host, err := hostTx("DeleteGroup", opts)
	if err != nil {
		return err
	}
	var issuers, clientIDs []string
	err = s.withAuthorityMutationIn(ctx, iam.SystemIdentity(), host, func(st *permissionGroupStore) error {
		if ref.IsRoot() {
			return fmt.Errorf("the root group cannot be deleted: %w", iam.ErrUnknownGroupPersona)
		}
		if !isUUID(ref.ID()) {
			return iam.ErrGroupNotFound
		}
		q := db.New(st.q)
		group, err := q.PermissionGroupForUpdate(ctx, ref.ID())
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !inView(ctx, groupTargetOf(group).Persona, groupTargetOf(group).TenantID) {
			return iam.ErrGroupNotFound
		}
		if err != nil || group.DeletedAt != nil {
			return err
		}
		persona := ident.Persona(group.Persona)
		if persona == iam.RootPersona() {
			return fmt.Errorf("the root group cannot be deleted: %w", iam.ErrUnknownGroupPersona)
		}
		gid := strings.ToLower(ref.ID())
		issuers, clientIDs, err = groupCredentialIdentifiers(ctx, st.q, gid)
		if err != nil {
			return err
		}
		surviving, err := outsideApplicationOwnerGroups(ctx, st, gid)
		if err != nil {
			return err
		}
		if err := q.PermissionGroupSoftDelete(ctx, db.PermissionGroupSoftDeleteParams{ID: gid, DeletedAt: st.now()}); err != nil {
			return err
		}
		if err := st.record(ctx, groupEvent(iam.EventGroupDeleted, gid, persona)); err != nil {
			return err
		}
		for _, id := range surviving {
			if err := s.requireRemainingOwner(ctx, st, id, iam.Subject{}); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil {
		s.evictGroupCredentials(issuers, clientIDs)
	}
	return err
}

// PurgeGroup permanently deletes a group, live or soft-deleted, with every
// role, key and link in it. Purging an unknown group is a no-op. In a tenant
// view, another tenant's group is ErrGroupNotFound, and stays.
func (s *Engine) PurgeGroup(ctx context.Context, ref iam.GroupRef, opts ...ops.Option) error {
	host, err := hostTx("PurgeGroup", opts)
	if err != nil {
		return err
	}
	outside := false
	var issuers, clientIDs []string
	err = s.withAuthorityMutationIn(ctx, iam.SystemIdentity(), host, func(st *permissionGroupStore) error {
		if ref.IsRoot() {
			return fmt.Errorf("the root group cannot be deleted: %w", iam.ErrUnknownGroupPersona)
		}
		if !isUUID(ref.ID()) {
			return iam.ErrGroupNotFound
		}
		gid := strings.ToLower(ref.ID())
		if _, viewed := tenancy.View(ctx); viewed {
			group, err := db.New(st.q).PermissionGroupForUpdate(ctx, gid)
			if err == nil && !inView(ctx, groupTargetOf(group).Persona, groupTargetOf(group).TenantID) {
				outside = true
				return iam.ErrGroupNotFound
			}
			if err != nil && !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		var err error
		issuers, clientIDs, err = groupCredentialIdentifiers(ctx, st.q, gid)
		if err != nil {
			return err
		}
		return s.deleteGroupTx(ctx, st, gid)
	})
	if errors.Is(err, iam.ErrGroupNotFound) && !outside {
		return nil
	}
	if err == nil {
		s.evictGroupCredentials(issuers, clientIDs)
	}
	return err
}
