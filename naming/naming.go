// Package naming is the naming policy AuthKit applies to usernames (tenant
// names, renamed only by an operator, keep the former-name reservation), for
// a host to apply to its own names (an OpenRails merchant's):
//
//   - An owner may rename itself, at most once per RenameCooldown.
//   - A name it renamed away from forwards to it, and nobody else may claim
//     it, for FormerNameReservation.
//   - A deleted owner's name stays reserved, and resolves to no one once the
//     owner is purged, until DeletedNameReservation after its deletion.
//
// A name is shown as spelled and compared by its Key. It depends only on the
// standard library.
package naming

import (
	"strings"
	"time"
)

const (
	// RenameCooldown is the least time between two renames of one owner.
	RenameCooldown = 72 * time.Hour
	// FormerNameReservation is how long a name renamed away from forwards
	// to its owner and stays reserved for it.
	FormerNameReservation = 90 * 24 * time.Hour
	// DeletedNameReservation is how long a deleted owner's name stays
	// reserved, counted from the deletion: through its recovery window, then
	// after its purge.
	DeletedNameReservation = 90 * 24 * time.Hour
)

// NextRename is the earliest instant an owner whose name last changed at
// changed may rename again.
func NextRename(changed time.Time) time.Time { return changed.Add(RenameCooldown) }

// FormerNameExpiry is when a name its owner renamed away from at renamed
// stops forwarding and may be claimed by another.
func FormerNameExpiry(renamed time.Time) time.Time { return renamed.Add(FormerNameReservation) }

// DeletedNameExpiry is when the name of an owner deleted at deleted may be
// claimed by another.
func DeletedNameExpiry(deleted time.Time) time.Time { return deleted.Add(DeletedNameReservation) }

// Key is what usernames are compared by: two names are the same name, and
// cannot both be held, when their keys are equal. It trims the name, lowers
// ASCII letters, then folds lookalikes, following Unicode TR39's confusables
// for the username alphabet (0→O, 1→l, I→l, m→rn): 0 is o, 1 and i are l,
// and m is rn. Changing it rekeys every stored name.
func Key(name string) string {
	name = strings.TrimSpace(name)
	var b strings.Builder
	b.Grow(len(name) + 2)
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		switch c {
		case '0':
			b.WriteByte('o')
		case '1', 'i':
			b.WriteByte('l')
		case 'm':
			b.WriteString("rn")
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}
