package engine

import "time"

// pendingHoldEnd is the latest a pending sign-up's name hold ends: holds last
// as long as the sign-up's code, renewed on each send. A claim no account has
// that lasts longer is a purged account's (iam.NameHold).
func (s *Engine) pendingHoldEnd() time.Time {
	return s.namingNow().Add(max(defaultEmailVerificationTTL, defaultPhoneVerificationTTL))
}
