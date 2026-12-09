// Package config provides internal normalization, derivation, tuning and
// validation helpers for AuthKit's public configuration types defined in
// github.com/open-rails/authkit/config.
package config

import (
	pub "github.com/open-rails/authkit/config"
	"github.com/open-rails/authkit/internal/ratelimit"
)

// Public configuration types re-exported as aliases so internal packages share
// one vocabulary without repeating imports.
type (
	Config                    = pub.Config
	Tenancy                   = pub.Tenancy
	AgreementConfig           = pub.AgreementConfig
	RemoteApplicationConfig   = pub.RemoteApplicationConfig
	DatabaseConfig            = pub.DatabaseConfig
	HTTPConfig                = pub.HTTPConfig
	MigrationOptions          = pub.MigrationOptions
	Deps                      = pub.Deps
	CaptchaVerifier           = pub.CaptchaVerifier
	AuthorizationServerConfig = pub.AuthorizationServerConfig
	GroupClientsConfig        = pub.GroupClientsConfig
	GroupClientScope          = pub.GroupClientScope
	OAuthClientConfig         = pub.OAuthClientConfig
	ResourceServerConfig      = pub.ResourceServerConfig
	OAuthGrantType            = pub.OAuthGrantType
	ProvisioningTarget        = pub.ProvisioningTarget
	ResourceConfig            = pub.ResourceConfig
	Roles                     = pub.Roles
	PersonaOption             = pub.PersonaOption
	PersonaDef                = pub.PersonaDef
	RootDef                   = pub.RootDef
	TenantDef                 = pub.TenantDef
	Resource                  = pub.Resource
	MemberPerms               = pub.MemberPerms
	CredentialPerms           = pub.CredentialPerms
	RolePerms                 = pub.RolePerms
	DirectoryPerms            = pub.DirectoryPerms
	TenantPerms               = pub.TenantPerms
	UserPerms                 = pub.UserPerms
)

const (
	TenancySingle = pub.TenancySingle
	TenancyMulti  = pub.TenancyMulti

	GrantAuthorizationCode = pub.GrantAuthorizationCode
	GrantRefreshToken      = pub.GrantRefreshToken
	GrantTokenExchange     = pub.GrantTokenExchange
	GrantClientCredentials = pub.GrantClientCredentials
	GrantJWTBearer         = pub.GrantJWTBearer

	APIKeys            = pub.APIKeys
	RemoteApplications = pub.RemoteApplications
	CustomRoles        = pub.CustomRoles
	OAuthClients       = pub.OAuthClients
)

// NewRoles starts a permission model; see github.com/open-rails/authkit/config.NewRoles.
func NewRoles(opts ...PersonaOption) *Roles { return pub.NewRoles(opts...) }

// RateLimit allows at most Limit requests per Window in one bucket, with an
// optional Cooldown between accepted requests.
type RateLimit = ratelimit.Limit
