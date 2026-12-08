package authkit

import (
	"context"

	"github.com/google/uuid"
	"github.com/open-rails/helpers/message"

	"github.com/open-rails/authkit/iam"
)

// Contacts is the directory as a sender's message.Contacts (User
// Intelligence's inbox, OpenRails' built-in notifier): where each person is
// reached now, nothing copied. The host's own users (Scope.Issuer "") are
// its live accounts, each with its verified email and verified phone and
// its username as its name; Scope.Tenant does not narrow them. An issuer's
// users are those it keeps in the group whose id is Scope.Tenant
// (RemoteUserInfo: pushed over SCIM or recorded from its tokens' claims),
// keyed by subject, each with the email the issuer asserts and its name;
// a tenant that is no live group holds none.
func (a *Client) Contacts() message.Contacts { return contacts{&a.scope} }

// Contacts is Client.Contacts scoped to this TenantClient.
func (t *TenantClient) Contacts() message.Contacts { return contacts{&t.scope} }

type contacts struct{ scope *clientScope }

func (c contacts) Recipients(ctx context.Context, scope message.Scope, ids []string) (map[string]message.Recipient, error) {
	if scope.Issuer == "" {
		return c.scope.engine.Recipients(c.scope.operationContext(ctx), ids)
	}
	out := map[string]message.Recipient{}
	group, err := uuid.Parse(scope.Tenant)
	if err != nil || group == uuid.Nil || len(ids) == 0 {
		return out, nil
	}
	users, err := remoteUserLookup{c.scope, iam.GroupByID(group.String()), scope.Issuer}.Get(ctx, ids)
	if err != nil {
		return nil, err
	}
	for id, u := range users {
		out[id] = message.Recipient{UserID: id, Name: u.Name, Email: u.Email}
	}
	return out, nil
}
