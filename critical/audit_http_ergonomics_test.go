package critical_test

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"testing"

	"github.com/google/uuid"
	"github.com/open-rails/authkit/iam"
)

type permissionSetResp struct {
	GroupID     string   `json:"group_id"`
	Persona     string   `json:"persona"`
	Role        *string  `json:"role"`
	Permissions []string `json:"permissions"`
}

type permissionBatchResp struct {
	Groups map[string]permissionSetResp `json:"groups"`
}

func TestAuditHTTPErgonomicsBatchPermissions(t *testing.T) {
	t.Parallel()
	f := newFixture(t, multiTenant)
	ctx := t.Context()

	t.Run("batch_matches_single_and_protects_oracles", func(t *testing.T) {
		tenantA := f.tenant
		tenantB := iam.NewTenantID()
		noError(t, f.auth.Tenants().Create(ctx, iam.Tenant{ID: tenantB, Slug: "batch-tenant-b"}))

		user := f.user(t)
		shopMine, err := f.auth.Groups().Create(ctx, iam.NewGroup{TenantID: tenantA, Persona: f.shop.Persona})
		noError(t, err)
		shopOther, err := f.auth.Groups().Create(ctx, iam.NewGroup{TenantID: tenantA, Persona: f.shop.Persona})
		noError(t, err)
		shopDeleted, err := f.auth.Groups().Create(ctx, iam.NewGroup{TenantID: tenantA, Persona: f.shop.Persona})
		noError(t, err)
		tenantBClient, err := f.auth.ForTenant(ctx, tenantB)
		noError(t, err)
		shopCrossTenant, err := tenantBClient.Groups().Create(ctx, iam.NewGroup{TenantID: tenantB, Persona: f.shop.Persona})
		noError(t, err)

		_, err = f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), iam.GroupByID(shopMine.ID), iam.UserSubject(user.ID), f.writer)
		noError(t, err)
		_, err = f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), iam.GroupByID(shopDeleted.ID), iam.UserSubject(user.ID), f.reader)
		noError(t, err)
		noError(t, f.auth.Groups().Delete(ctx, iam.GroupByID(shopDeleted.ID)))

		tokens := f.signIn(t, user)
		unknownID := uuid.NewString()

		// Duplicate group_id values must be deduplicated cleanly.
		q := url.Values{}
		for _, id := range []string{"root", shopMine.ID, shopMine.ID, shopOther.ID, shopDeleted.ID, shopCrossTenant.ID, unknownID} {
			q.Add("group_id", id)
		}
		res := f.call(t, http.MethodGet, "/me/permissions/batch?"+q.Encode(), tokens.AccessToken, nil)
		res.want(t, http.StatusOK, "")

		var batch permissionBatchResp
		decode(t, res.body, &batch)
		if len(batch.Groups) != 6 {
			t.Fatalf("got %d batch entries, want 6: %+v", len(batch.Groups), batch.Groups)
		}

		// Compare every entry against single GET /me/permissions.
		for _, reqID := range []string{"root", shopMine.ID, shopOther.ID, shopDeleted.ID, shopCrossTenant.ID, unknownID} {
			singleRes := f.call(t, http.MethodGet, "/me/permissions?group_id="+url.QueryEscape(reqID), tokens.AccessToken, nil)
			singleRes.want(t, http.StatusOK, "")
			var want permissionSetResp
			decode(t, singleRes.body, &want)

			got, ok := batch.Groups[reqID]
			if !ok {
				t.Fatalf("missing key %q in batch response", reqID)
			}
			slices.Sort(got.Permissions)
			slices.Sort(want.Permissions)
			roleEq := (got.Role == nil && want.Role == nil) || (got.Role != nil && want.Role != nil && *got.Role == *want.Role)
			if got.GroupID != want.GroupID || got.Persona != want.Persona || !roleEq || !slices.Equal(got.Permissions, want.Permissions) {
				t.Fatalf("batch[%q] = %+v, single = %+v", reqID, got, want)
			}
		}

		// Granted shop group reveals persona, role, and expanded permissions.
		mine := batch.Groups[shopMine.ID]
		if mine.Persona != f.shop.Persona.String() || mine.Role == nil || *mine.Role != f.writer.String() {
			t.Fatalf("unexpected granted group result: %+v", mine)
		}
		if !slices.Contains(mine.Permissions, f.read.String()) || !slices.Contains(mine.Permissions, f.write.String()) {
			t.Fatalf("expected read+write permissions, got %v", mine.Permissions)
		}

		// Oracle protection: ungranted, deleted, cross-tenant, and unknown groups reveal neither persona nor role.
		for _, hidden := range []string{shopOther.ID, shopDeleted.ID, shopCrossTenant.ID, unknownID} {
			entry := batch.Groups[hidden]
			if entry.Persona != "" || entry.Role != nil || len(entry.Permissions) != 0 || entry.GroupID != hidden {
				t.Fatalf("oracle leak for %q: %+v", hidden, entry)
			}
		}
	})

	t.Run("direct_flag_excludes_inherited_root_permissions", func(t *testing.T) {
		rootOwner := f.user(t)
		_, err := f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), iam.RootGroup(), iam.UserSubject(rootOwner.ID), f.roles.Root.Owner)
		noError(t, err)
		shop, err := f.auth.Groups().Create(ctx, iam.NewGroup{TenantID: f.tenant, Persona: f.shop.Persona})
		noError(t, err)
		tokens := f.signIn(t, rootOwner)

		q := url.Values{}
		q.Add("group_id", "root")
		q.Add("group_id", shop.ID)

		inheritedRes := f.call(t, http.MethodGet, "/me/permissions/batch?"+q.Encode(), tokens.AccessToken, nil)
		inheritedRes.want(t, http.StatusOK, "")
		var inherited permissionBatchResp
		decode(t, inheritedRes.body, &inherited)
		if !slices.Contains(inherited.Groups[shop.ID].Permissions, f.read.String()) {
			t.Fatalf("expected inherited root permissions on shop, got %+v", inherited.Groups[shop.ID])
		}

		q.Set("direct", "true")
		directRes := f.call(t, http.MethodGet, "/me/permissions/batch?"+q.Encode(), tokens.AccessToken, nil)
		directRes.want(t, http.StatusOK, "")
		var direct permissionBatchResp
		decode(t, directRes.body, &direct)
		if len(direct.Groups[shop.ID].Permissions) != 0 || direct.Groups[shop.ID].Role != nil {
			t.Fatalf("direct=true must exclude inherited permissions on shop, got %+v", direct.Groups[shop.ID])
		}
		if len(direct.Groups["root"].Permissions) == 0 || direct.Groups["root"].Role == nil {
			t.Fatalf("direct=true must keep direct root role/permissions, got %+v", direct.Groups["root"])
		}
	})

	t.Run("validation_and_auth", func(t *testing.T) {
		// Unauthenticated -> 401.
		f.call(t, http.MethodGet, "/me/permissions/batch?group_id=root", "", nil).want(t, http.StatusUnauthorized, "")

		user := f.user(t)
		tokens := f.signIn(t, user)

		// No group_id -> 200 empty map.
		emptyRes := f.call(t, http.MethodGet, "/me/permissions/batch", tokens.AccessToken, nil)
		emptyRes.want(t, http.StatusOK, "")
		var empty permissionBatchResp
		decode(t, emptyRes.body, &empty)
		if len(empty.Groups) != 0 {
			t.Fatalf("expected empty map, got %+v", empty.Groups)
		}

		// Empty group_id value -> 400 invalid_request.
		f.call(t, http.MethodGet, "/me/permissions/batch?group_id=", tokens.AccessToken, nil).want(t, http.StatusBadRequest, "invalid_request")

		// More than 20 unique group_ids -> 400 invalid_request.
		q := url.Values{}
		for range 21 {
			q.Add("group_id", uuid.NewString())
		}
		f.call(t, http.MethodGet, "/me/permissions/batch?"+q.Encode(), tokens.AccessToken, nil).want(t, http.StatusBadRequest, "invalid_request")
	})
}

func TestAuditHTTPErgonomicsMembersUserIDFilter(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	ctx := t.Context()

	owner := f.user(t)
	writer := f.user(t)
	reader := f.user(t)
	outsider := f.user(t)

	shop, err := f.auth.Groups().Create(ctx, iam.NewGroup{TenantID: f.tenant, Persona: f.shop.Persona})
	noError(t, err)
	_, err = f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), iam.GroupByID(shop.ID), iam.UserSubject(owner.ID), f.shop.Owner)
	noError(t, err)
	_, err = f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), iam.GroupByID(shop.ID), iam.UserSubject(writer.ID), f.writer)
	noError(t, err)
	_, err = f.auth.Groups().SetRole(ctx, iam.SystemIdentity(), iam.GroupByID(shop.ID), iam.UserSubject(reader.ID), f.reader)
	noError(t, err)

	tokens := f.signIn(t, owner)

	t.Run("filters_to_single_member_with_expand", func(t *testing.T) {
		path := fmt.Sprintf("/groups/%s/members?user_id=%s&expand=user", shop.ID, url.QueryEscape(writer.ID))
		res := f.call(t, http.MethodGet, path, tokens.AccessToken, nil)
		res.want(t, http.StatusOK, "")

		var page iam.ListPage[iam.GroupMember]
		decode(t, res.body, &page)
		if len(page.Items) != 1 || page.Next != "" {
			t.Fatalf("got %d items (next=%q), want 1 item and empty next: %+v", len(page.Items), page.Next, page)
		}
		got := page.Items[0]
		if got.Subject != iam.UserSubject(writer.ID) || got.Role != f.writer || got.User == nil || got.User.ID != writer.ID {
			t.Fatalf("unexpected member result: %+v", got)
		}
	})

	t.Run("combines_with_role_kind_nonmember_and_invalid_uuid", func(t *testing.T) {
		// Matching role succeeds.
		matchPath := fmt.Sprintf("/groups/%s/members?user_id=%s&role=%s", shop.ID, url.QueryEscape(writer.ID), url.QueryEscape(f.writer.String()))
		res := f.call(t, http.MethodGet, matchPath, tokens.AccessToken, nil)
		res.want(t, http.StatusOK, "")
		var matched iam.ListPage[iam.GroupMember]
		decode(t, res.body, &matched)
		if len(matched.Items) != 1 || matched.Items[0].Subject.ID != writer.ID {
			t.Fatalf("expected matching member, got %+v", matched)
		}

		// Non-matching role returns empty.
		otherRolePath := fmt.Sprintf("/groups/%s/members?user_id=%s&role=%s", shop.ID, url.QueryEscape(writer.ID), url.QueryEscape(f.reader.String()))
		res = f.call(t, http.MethodGet, otherRolePath, tokens.AccessToken, nil)
		res.want(t, http.StatusOK, "")
		var empty iam.ListPage[iam.GroupMember]
		decode(t, res.body, &empty)
		if len(empty.Items) != 0 {
			t.Fatalf("expected empty list for mismatched role, got %+v", empty)
		}

		// Non-user kind returns empty.
		kindPath := fmt.Sprintf("/groups/%s/members?user_id=%s&kind=remote_application", shop.ID, url.QueryEscape(writer.ID))
		res = f.call(t, http.MethodGet, kindPath, tokens.AccessToken, nil)
		res.want(t, http.StatusOK, "")
		decode(t, res.body, &empty)
		if len(empty.Items) != 0 {
			t.Fatalf("expected empty list for non-user kind, got %+v", empty)
		}

		// Non-member UUID returns empty.
		outsiderPath := fmt.Sprintf("/groups/%s/members?user_id=%s", shop.ID, url.QueryEscape(outsider.ID))
		res = f.call(t, http.MethodGet, outsiderPath, tokens.AccessToken, nil)
		res.want(t, http.StatusOK, "")
		decode(t, res.body, &empty)
		if len(empty.Items) != 0 {
			t.Fatalf("expected empty list for non-member, got %+v", empty)
		}

		// Malformed UUID returns empty (200, never 500).
		badUUIDPath := fmt.Sprintf("/groups/%s/members?user_id=not-a-uuid", shop.ID)
		res = f.call(t, http.MethodGet, badUUIDPath, tokens.AccessToken, nil)
		res.want(t, http.StatusOK, "")
		decode(t, res.body, &empty)
		if len(empty.Items) != 0 {
			t.Fatalf("expected empty list for malformed user_id, got %+v", empty)
		}
	})

	t.Run("respects_live_only_in_engine", func(t *testing.T) {
		noError(t, f.auth.Users().Ban(ctx, iam.SystemIdentity(), reader.ID, iam.Ban{Reason: "test"}))
		livePage, err := f.auth.Groups().Members(ctx, iam.GroupByID(shop.ID), iam.MemberQuery{
			UserID:   reader.ID,
			LiveOnly: true,
		})
		noError(t, err)
		if len(livePage.Items) != 0 {
			t.Fatalf("expected banned user excluded with LiveOnly=true, got %+v", livePage)
		}
		allPage, err := f.auth.Groups().Members(ctx, iam.GroupByID(shop.ID), iam.MemberQuery{
			UserID:   reader.ID,
			LiveOnly: false,
		})
		noError(t, err)
		if len(allPage.Items) != 1 || allPage.Items[0].Subject.ID != reader.ID {
			t.Fatalf("expected banned user included with LiveOnly=false, got %+v", allPage)
		}
	})
}
