package iam_test

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/open-rails/authkit/iam"
)

func TestRouteGroupPresets(t *testing.T) {
	app := iam.AppRouteGroups()
	wantApp := []iam.RouteGroup{
		iam.RouteAuth,
		iam.RouteRegistration,
		iam.RouteAccount,
		iam.RouteBrowserOIDC,
		iam.RouteAdmin,
		iam.RoutePermissionGroups,
	}
	if !slices.Equal(app, wantApp) {
		t.Fatalf("AppRouteGroups() = %v, want %v", app, wantApp)
	}

	ent := iam.EnterpriseRouteGroups()
	wantEnt := []iam.RouteGroup{
		iam.RouteInvitations,
		iam.RouteSetup,
		iam.RouteAuthorizationServer,
		iam.RouteSCIM,
	}
	if !slices.Equal(ent, wantEnt) {
		t.Fatalf("EnterpriseRouteGroups() = %v, want %v", ent, wantEnt)
	}

	if def := iam.DefaultRouteGroups(); !slices.Equal(def, app) {
		t.Fatalf("DefaultRouteGroups() = %v, want AppRouteGroups() %v", def, app)
	}

	all := iam.AllRouteGroups()
	wantAll := append(slices.Clone(wantApp), wantEnt...)
	if !slices.Equal(all, wantAll) {
		t.Fatalf("AllRouteGroups() = %v, want %v", all, wantAll)
	}

	// App and Enterprise must be disjoint, and explicit opt-ins must not be in AllRouteGroups.
	for _, g := range ent {
		if slices.Contains(app, g) {
			t.Fatalf("AppRouteGroups() unexpectedly contains enterprise group %q", g)
		}
	}
	for _, optIn := range []iam.RouteGroup{iam.RouteDeviceKeys, iam.RoutePasswordless, iam.RoutePersonalAccessTokens} {
		if slices.Contains(all, optIn) {
			t.Fatalf("AllRouteGroups() unexpectedly contains opt-in group %q", optIn)
		}
	}

	// Mutating a returned slice must not affect subsequent calls.
	app[0] = iam.RouteSCIM
	if iam.AppRouteGroups()[0] != iam.RouteAuth {
		t.Fatal("AppRouteGroups() returned a shared backing slice")
	}
}

func TestParseIdentifiers(t *testing.T) {
	p, err := iam.ParsePersona("channel-1")
	if err != nil || p.String() != "channel-1" || p.IsZero() {
		t.Fatalf("ParsePersona(valid) = (%q, %v)", p, err)
	}
	for _, bad := range []string{"", "Upper", "1bad", "bad_name", "a:b"} {
		if got, err := iam.ParsePersona(bad); err == nil || !got.IsZero() {
			t.Fatalf("ParsePersona(%q) = (%q, %v), want error", bad, got, err)
		}
	}
	var up iam.Persona
	if err := up.UnmarshalText(nil); err != nil || !up.IsZero() {
		t.Fatalf("Persona.UnmarshalText(nil) = (%q, %v), want zero value", up, err)
	}

	r, err := iam.ParseRole("channel:moderator")
	if err != nil || r.String() != "channel:moderator" || r.Persona().String() != "channel" || r.Name() != "moderator" {
		t.Fatalf("ParseRole(valid) = (%q, %v)", r, err)
	}
	for _, bad := range []string{"", "channel", "channel:", ":mod", "channel:mod:extra", "Channel:mod"} {
		if got, err := iam.ParseRole(bad); err == nil || !got.IsZero() {
			t.Fatalf("ParseRole(%q) = (%q, %v), want error", bad, got, err)
		}
	}
	var ur iam.Role
	if err := ur.UnmarshalText(nil); err != nil || !ur.IsZero() {
		t.Fatalf("Role.UnmarshalText(nil) = (%q, %v), want zero value", ur, err)
	}

	perm, err := iam.ParsePerm("channel:posts:edit")
	if err != nil || perm.String() != "channel:posts:edit" || perm.Persona().String() != "channel" {
		t.Fatalf("ParsePerm(valid) = (%q, %v)", perm, err)
	}
	wild, err := iam.ParsePerm("channel:*")
	if err != nil || !wild.Covers(perm) {
		t.Fatalf("ParsePerm(wildcard) = (%q, %v)", wild, err)
	}
	for _, bad := range []string{"", "*", "channel", "channel:", ":posts:edit", "Channel:posts:edit"} {
		if got, err := iam.ParsePerm(bad); err == nil || !got.IsZero() {
			t.Fatalf("ParsePerm(%q) = (%q, %v), want error", bad, got, err)
		}
	}
	var uperm iam.Perm
	if err := uperm.UnmarshalText(nil); err != nil || !uperm.IsZero() {
		t.Fatalf("Perm.UnmarshalText(nil) = (%q, %v), want zero value", uperm, err)
	}
}

func TestPermsHelper(t *testing.T) {
	p1, err := iam.ParsePerm("shop:orders:read")
	if err != nil {
		t.Fatal(err)
	}
	p2, err := iam.ParsePerm("shop:orders:write")
	if err != nil {
		t.Fatal(err)
	}

	grants := iam.Perms(p1, p2)
	if len(grants) != 2 {
		t.Fatalf("len(Perms) = %d, want 2", len(grants))
	}
	if grants[0] != p1 || grants[1] != p2 {
		t.Fatalf("Perms = %v, want [%v %v]", grants, p1, p2)
	}
	if empty := iam.Perms(); len(empty) != 0 {
		t.Fatalf("len(Perms()) = %d, want 0", len(empty))
	}
}

func TestTenantAndPermissionErrorSentinels(t *testing.T) {
	cases := []struct {
		name       string
		err        iam.Error
		wantStatus int
		wantCode   string
		wantType   string
		roundTrip  bool
	}{
		{"ErrTenantRequired", iam.ErrTenantRequired, http.StatusBadRequest, "tenant_required", "invalid_request_error", true},
		{"ErrTenantNotFound", iam.ErrTenantNotFound, http.StatusNotFound, "tenant_not_found", "invalid_request_error", true},
		{"ErrTenantMismatch", iam.ErrTenantMismatch, http.StatusForbidden, "tenant_mismatch", "authorization_error", true},
		{"ErrUnknownPermission", iam.ErrUnknownPermission, http.StatusInternalServerError, "internal_error", "api_error", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.err.Status() != tc.wantStatus {
				t.Fatalf("Status() = %d, want %d", tc.err.Status(), tc.wantStatus)
			}
			if tc.err.Code() != tc.wantCode {
				t.Fatalf("Code() = %q, want %q", tc.err.Code(), tc.wantCode)
			}
			wrapped := fmt.Errorf("context: %w", tc.err)
			if !errors.Is(wrapped, tc.err) {
				t.Fatalf("errors.Is(wrapped, %s) = false", tc.name)
			}
			asErr, ok := iam.AsError(wrapped)
			if !ok || asErr.Status() != tc.wantStatus || asErr.Code() != tc.wantCode {
				t.Fatalf("AsError(wrapped) = (%v, %v), want status=%d code=%q", asErr, ok, tc.wantStatus, tc.wantCode)
			}

			status, env := iam.ErrorResponse(wrapped)
			if status != tc.wantStatus || env.Error.Code != tc.wantCode || env.Error.Type != tc.wantType {
				t.Fatalf("ErrorResponse = (%d, %+v), want (%d, code=%q, type=%q)", status, env.Error, tc.wantStatus, tc.wantCode, tc.wantType)
			}

			rec := httptest.NewRecorder()
			iam.WriteError(rec, wrapped)
			resp := rec.Result()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("WriteError status = %d, want %d", resp.StatusCode, tc.wantStatus)
			}
			decoded := iam.DecodeError(&http.Response{StatusCode: resp.StatusCode, Body: http.NoBody})
			if decoded == nil {
				t.Fatal("DecodeError(empty body) = nil")
			}
			decoded = iam.DecodeError(&http.Response{StatusCode: resp.StatusCode, Body: nopCloser(rec.Body.Bytes())})
			if tc.roundTrip && !errors.Is(decoded, tc.err) {
				t.Fatalf("DecodeError round-trip did not match %s: %v", tc.name, decoded)
			}
		})
	}
}

type bytesCloser struct{ *bytes.Reader }

func (bytesCloser) Close() error { return nil }

func nopCloser(b []byte) bytesCloser { return bytesCloser{bytes.NewReader(b)} }
