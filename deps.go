package authkit

import "github.com/open-rails/authkit/internal/config"

// Deps is everything AuthKit reaches outside the process through: the store,
// keys, identity providers, senders and the host's hooks.
type Deps = config.Deps

// CaptchaVerifier checks the bot challenge a browser solved
// (adapters/captcha.New).
type CaptchaVerifier = config.CaptchaVerifier
