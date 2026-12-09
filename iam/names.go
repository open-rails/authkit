package iam

import "time"

// NameResolution always addresses one immutable owner. An alias points directly
// to that owner; CanonicalName reflects its current spelling, never an alias chain.
// AliasExpiresAt is nil for canonical names and permanent aliases; IsAlias tells
// them apart. Expired aliases are not resolutions.
type NameResolution struct {
	ID             string     `json:"id"`
	CanonicalName  string     `json:"canonical_name"`
	IsAlias        bool       `json:"is_alias"`
	AliasExpiresAt *time.Time `json:"alias_expires_at,omitempty"`
}

// NameAdmissionRequest is the username admission hook's operation context.
// Names are spelled as typed; a hook compares them by naming.Key, and a
// rename to the current name's key is a respelling.
type NameAdmissionRequest struct {
	UserID string // Empty only before a new account is created.
	// SubjectID is the account making the change: the user, or staff.
	SubjectID     string
	CurrentName   string
	RequestedName string
	Operation     NameOperation
}
type NameOperation string

const (
	NameCreate NameOperation = "create"
	NameRename NameOperation = "rename"
)

// NameHold is what holds a username, by its key (naming.Key), so that no one
// else may claim it.
type NameHold string

const (
	// NameHoldCurrent: an account's username.
	NameHoldCurrent NameHold = "current"
	// NameHoldDeleted: a deleted account's username, while the account can
	// be restored.
	NameHoldDeleted NameHold = "deleted"
	// NameHoldFormer: a name an account renamed away from, reserved for it
	// until it expires.
	NameHoldFormer NameHold = "former"
	// NameHoldPurged: a purged account's username.
	NameHoldPurged NameHold = "purged"
	// NameHoldPending: a sign-up's username while it waits for its code.
	NameHoldPending NameHold = "pending"
)

// NameReservation is a username held for no one who may claim it: a former
// name, a deleted or purged account's, a pending sign-up's. OwnerID is the
// account it is held for (a purged account's former id; a pending sign-up's
// account to be). ExpiresAt is when it frees by itself; a deleted account's
// name frees then unless the account is restored.
type NameReservation struct {
	Name      string     `json:"name"`
	Hold      NameHold   `json:"hold"`
	OwnerID   string     `json:"owner_id"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// NameReservationQuery selects reservations by key order: the one of Name
// (compared by key), and those Holds names (empty: every hold but current,
// which no query lists).
type NameReservationQuery struct {
	Name  string
	Holds []NameHold
	Page  PageRequest
}

// NameRelease frees the reservations of Name, of Holds, or of both (one is
// required); only former, purged and pending names are released, and naming
// an account's name (current or deleted) is ErrNameHeldByAccount. Reason is
// required and recorded with each name. DryRun answers what it would release
// and changes nothing.
type NameRelease struct {
	Name   string
	Holds  []NameHold
	Reason string
	DryRun bool
}

// NameReleaseResult is every reservation released, or with DryRun that would
// be.
type NameReleaseResult struct {
	Released []NameReservation `json:"released"`
	DryRun   bool              `json:"dry_run"`
}
