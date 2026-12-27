package iam

import "time"

// Bulk import of accounts and legacy identities, for migrations. Every import
// is a host operation: your code decides.

// ImportUser is one account to import. A row with an ID is the account of
// that ID, or a new one; a row without one finds an existing account by
// Email, Phone or Username (canonical or a live alias). ImportOptions decides
// what happens when a row finds one.
type ImportUser struct {
	// ID, when set, is the new account's id, or the existing account a Merge
	// updates. It must be a UUID. A new account's Username that AuthKit holds
	// otherwise (NameHold: another account's name or a lookalike of it,
	// a former, deleted or purged account's name, a pending sign-up's, or an
	// earlier row's) becomes <Username>-<n>, the smallest n whose key is
	// free, within the 64-character limit (ImportRow.Username). A rerun finds
	// the account by its ID and renames nothing. Without an ID, the username
	// identifies the row, so it is never changed.
	ID string
	// Email and Phone import unverified: another system's "verified" is not
	// proof (someone may have confirmed another person's address there). The
	// account is unproven until it proves one here (a code or a reset link).
	// It signs in by its password meanwhile, and that proves no address. Until
	// proof it adds no login method or address, and its first proof retires the
	// imported credentials and other addresses. The password survives only a
	// proof by its holder: a session that signed in with it, or the code a
	// password sign-in sent, confirmed with that sign-in's password proof.
	Email    string
	Phone    string
	Username string
	// PasswordHash is validated before it is stored; HashLegacyResetRequired
	// keeps any value and makes the account reset its password: its password
	// sign-in answers password_reset_required to any password, which shows
	// that the account exists.
	PasswordHash *PasswordHash
	// PasswordResetRequired preserves a forced one-time password reset flag
	// alongside PasswordHash (so login only dispatches a reset link on the
	// matching password and password reset rejects reusing it). Ignored when
	// PasswordHash is nil.
	PasswordResetRequired bool
	// Ban imports a ban as it stood: At, when it began, is neither in the
	// future nor before the account's creation (a merge's, once merged), and
	// nil when the source recorded none (unknown, never the import's time);
	// By (the banning account) is optional.
	Ban *BanState
	// PublicMetadata is the account's public metadata (iam.PublicUser):
	// anyone may read it, so import only public fields.
	PublicMetadata map[string]any
	// CreatedAt nil is unknown, and stays unknown (User.CreatedAt nil): an
	// import never dates an account at its own time.
	CreatedAt *time.Time
	// UpdatedAt nil is the import's time: it writes the row.
	UpdatedAt *time.Time
	LastLogin *time.Time
	// PreferredLanguage is validated as UpdateUser validates it.
	PreferredLanguage string
	// DeletedAt, neither in the future nor before the account's creation
	// (a merge's, once merged), imports the account (a new one, or with
	// ImportMerge a live one) as the system's DeleteUsers at that time would
	// have left it: the 30-day recovery window runs from DeletedAt
	// (RestoreUsers restores it, signing in does not), and once the window
	// has passed the account is purged after Deps.OnPurge. Such rows need
	// River, as DeleteUsers does.
	DeletedAt *time.Time
	// Providers are external identities the account signs in with, linked as
	// LinkProvider links them, at most one per issuer; Solana wallets import
	// only through ImportSolanaLinks. A row naming an identity another account
	// holds, or an earlier row of the batch names, is rejected with
	// "provider_already_linked".
	Providers []ProviderLink
}

// ImportConflict is what ImportUsers does with a row that finds an account.
type ImportConflict string

const (
	// ImportSkip leaves the account unchanged. It is the default.
	ImportSkip ImportConflict = "skip"
	// ImportMerge updates the live account the row's ID names. It merges
	// PublicMetadata's top-level keys over the account's, keeps the earlier
	// CreatedAt (a known one fills an unknown one) and the later LastLogin,
	// fills a PreferredLanguage the account lacks, links Providers, and stores
	// PasswordHash when the account has no password. It imposes the row's Ban
	// when that ban is in force and the account has none in force, and
	// deletes the account as of DeletedAt, each as the system would have at
	// that instant: credentials revoked, user.banned or user.deleted dated
	// then (a ban of unknown start: when recorded), and the recovery window
	// running from DeletedAt. The last usable owner of a group is rejected
	// with ImportLastOwner and left as it was. It never changes identity,
	// contacts or verification, and never lifts or alters a ban or deletion.
	// A row that finds an account only by email, phone or username is
	// skipped with ImportUnboundMatch: matching is not proof.
	ImportMerge ImportConflict = "merge"
)

// ImportOptions tunes ImportUsers.
type ImportOptions struct {
	OnConflict ImportConflict
	// ReservedUsernameKeys is the set of legacy usernames, keyed by naming.Key.
	// Pass the full source set on every batch, including users imported later.
	// Only generated suffixes avoid these keys. Rows can still claim their
	// requested names under the usual rules. Keep the set read-only during import.
	ReservedUsernameKeys map[string]struct{}
}

// ImportStatus is one row's outcome.
type ImportStatus string

const (
	ImportInserted ImportStatus = "inserted"
	ImportSkipped  ImportStatus = "skipped"
	ImportMerged   ImportStatus = "merged"
	ImportRejected ImportStatus = "rejected"
)

// ImportMatch names the identifier that found an existing account, the first
// of id, email, phone and username that did.
type ImportMatch string

const (
	ImportMatchID       ImportMatch = "id"
	ImportMatchEmail    ImportMatch = "email"
	ImportMatchPhone    ImportMatch = "phone"
	ImportMatchUsername ImportMatch = "username"
)

// ImportReason explains a skipped or rejected import row: one of the
// constants below, or the validation code of the rejected field (such as
// "invalid_email").
type ImportReason string

const (
	ImportAlreadyExists                ImportReason = "already_exists"
	ImportDuplicateInBatch             ImportReason = "duplicate_in_batch"
	ImportUnboundMatch                 ImportReason = "unbound_match"
	ImportDeleted                      ImportReason = "deleted"
	ImportIdentifierConflict           ImportReason = "identifier_conflict"
	ImportUsernameUnavailable          ImportReason = "username_unavailable"
	ImportProviderAlreadyLinked        ImportReason = "provider_already_linked"
	ImportProviderChangeRequiresUnlink ImportReason = "provider_change_requires_unlink"
	ImportInvalidID                    ImportReason = "invalid_id"
	ImportInvalidText                  ImportReason = "invalid_text"
	ImportInvalidPasswordHash          ImportReason = "invalid_password_hash"
	ImportInvalidBan                   ImportReason = "invalid_ban"
	ImportInvalidProvider              ImportReason = "invalid_provider"
	ImportInvalidDeletedAt             ImportReason = "invalid_deleted_at"
	// ImportLastOwner: a merged ban or deletion would leave a group without
	// a usable owner.
	ImportLastOwner ImportReason = "last_owner"
	// Solana link rows.
	ImportInvalidUserID           ImportReason = "invalid_user_id"
	ImportInvalidAddress          ImportReason = "invalid_address"
	ImportMissingSource           ImportReason = "missing_source"
	ImportMissingSourceID         ImportReason = "missing_source_id"
	ImportMissingUser             ImportReason = "missing_user"
	ImportAddressOwnedByOtherUser ImportReason = "address_owned_by_other_user"
	ImportAlreadyVerified         ImportReason = "already_verified"
	ImportAlreadyImported         ImportReason = "already_imported"
	ImportUserHasDifferentAddress ImportReason = "user_has_different_address"
	ImportProviderLinkConflict    ImportReason = "provider_link_conflict"
)

// ImportRow is one row's outcome. Every row but a rejected one has UserID;
// skipped and merged rows say which identifier found the account, and
// Reason explains skipped and rejected rows. An inserted row whose username
// AuthKit held has the name its account took, Username, and what held its
// own, NameHold.
type ImportRow struct {
	Index     int          `json:"index"`
	UserID    string       `json:"user_id"`
	MatchedBy ImportMatch  `json:"matched_by"`
	Status    ImportStatus `json:"status"`
	Reason    ImportReason `json:"reason"`
	Username  string       `json:"username"`
	NameHold  NameHold     `json:"name_hold"`
}

// ImportResult reports every row, in input order. Renamed counts the
// inserted rows that took another name.
type ImportResult struct {
	Rows     []ImportRow `json:"rows"`
	Inserted int         `json:"inserted"`
	Renamed  int         `json:"renamed"`
	Skipped  int         `json:"skipped"`
	Merged   int         `json:"merged"`
	Rejected int         `json:"rejected"`
}

// ImportSolanaLink reserves a legacy wallet address for an account. It is not
// a login method until the owner proves the wallet through Sign-In with Solana.
type ImportSolanaLink struct {
	UserID          string
	Address         string
	Source          string
	SourceID        string
	SourceCreatedAt *time.Time
}

// ImportSolanaLinkRow is one wallet row's outcome: inserted, skipped or
// rejected.
type ImportSolanaLinkRow struct {
	Index   int          `json:"index"`
	UserID  string       `json:"user_id"`
	Address string       `json:"address"`
	Status  ImportStatus `json:"status"`
	Reason  ImportReason `json:"reason"`
}

// ImportSolanaLinksResult reports every wallet row, in input order.
type ImportSolanaLinksResult struct {
	Rows     []ImportSolanaLinkRow `json:"rows"`
	Inserted int                   `json:"inserted"`
	Skipped  int                   `json:"skipped"`
	Rejected int                   `json:"rejected"`
}

// ProviderLink is an external identity to sign in with: the provider's issuer
// and subject, its configured name, and the email it reported.
type ProviderLink struct {
	Issuer   string
	Subject  string
	Provider string
	Email    string
}
