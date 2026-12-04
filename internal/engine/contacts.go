package engine

import (
	"context"

	"github.com/open-rails/helpers/message"

	"github.com/open-rails/authkit/internal/db"
)

// Recipients are the live accounts among ids where a message reaches them:
// each one's verified email and verified phone, and its username as its name.
// A deleted, purged, unknown or malformed id is absent.
func (s *Engine) Recipients(ctx context.Context, ids []string) (map[string]message.Recipient, error) {
	out := map[string]message.Recipient{}
	if _, err := s.tenantID(ctx); err != nil {
		return out, err
	}
	if err := s.requirePG(); err != nil {
		return out, err
	}
	valid := make([]string, 0, len(ids))
	for _, id := range ids {
		if id, ok := canonicalUUID(id); ok {
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		return out, nil
	}
	users, err := s.q.TenantUsersByIDs(ctx, db.TenantUsersByIDsParams{TenantID: s.tenantKey(ctx), Ids: valid})
	if err != nil {
		return nil, err
	}
	for _, u := range users {
		if u.DeletedAt != nil {
			continue
		}
		r := message.Recipient{UserID: u.ID, Name: deref(u.Username)}
		if u.Email != nil && u.EmailVerified {
			r.Email = *u.Email
		}
		if u.PhoneNumber != nil && u.PhoneVerified {
			r.Phone = *u.PhoneNumber
		}
		out[u.ID] = r
	}
	return out, nil
}
