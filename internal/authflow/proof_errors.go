package authflow

import "errors"

// A code, link, challenge or ceremony answer that fails: ErrProofUnverifiable
// when it is wrong, unknown, spent or expired; ErrProofMismatch when it is for
// another account, purpose or channel, or the request names none.
var (
	ErrProofUnverifiable = errors.New("authkit: proof does not verify")
	ErrProofMismatch     = errors.New("authkit: proof is for another request")
)
