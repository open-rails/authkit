package authkit

import (
	"context"
	"net/http"

	"github.com/open-rails/authkit/config"
	"github.com/open-rails/authkit/internal/password"
)

// Deps is everything AuthKit reaches outside the process through: the store,
// keys, identity providers, senders and the host's hooks.
type Deps = config.Deps

// CaptchaVerifier checks the bot challenge a browser solved
// (adapters/captcha.New).
type CaptchaVerifier = config.CaptchaVerifier

// NewHIBPBreachChecker returns a k-anonymity Have I Been Pwned range checker
// suitable for Deps.PasswordBreachChecker. Passing nil uses a default HTTP
// client with a 3-second timeout and Add-Padding: true.
func NewHIBPBreachChecker(client *http.Client) func(context.Context, string) (bool, error) {
	return password.NewHIBPChecker(password.HIBPConfig{Client: client})
}
