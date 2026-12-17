package engine

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/open-rails/authkit/internal/config"
	"github.com/open-rails/authkit/keys"
)

// Development-key unit cases beside AK-J01-C08, exercising resolveEngineKeys
// directly without requiring a database pool.

const (
	localIssuer      = "http://localhost:4780"
	productionIssuer = "https://auth.example.com"
)

type devKeyBoot struct {
	owned *keys.FileSource
	err   error
	logs  string
}

func bootKeys(t *testing.T, issuer string, src keys.Source) devKeyBoot {
	t.Helper()
	var logs bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logs, nil))
	cfg := config.Config{Issuer: issuer}
	norm, _, err := config.Normalize(cfg, config.Deps{KeySource: src, Logger: log})
	if err != nil {
		return devKeyBoot{err: err, logs: logs.String()}
	}
	_, owned, _, _, err := resolveEngineKeys(norm, src, log)
	if owned != nil {
		t.Cleanup(owned.Close)
	}
	return devKeyBoot{owned: owned, err: err, logs: logs.String()}
}

func (b devKeyBoot) developmentLines() int {
	return strings.Count(b.logs, "signing with development keys")
}

func mustBoot(t *testing.T, b devKeyBoot) devKeyBoot {
	t.Helper()
	if b.err != nil {
		t.Fatalf("resolveEngineKeys: %v", b.err)
	}
	return b
}

func readKey(t *testing.T, dir, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func writeKey(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func provisionedKeysJSON(t *testing.T, development bool) []byte {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]any{
		"signing_keys": []map[string]string{{"kid": "provisioned", "private_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}))}},
		"development":  development,
	})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func assertDevelopmentKeys(t *testing.T, dir string) {
	t.Helper()
	var envelope struct{ Development bool }
	if err := json.Unmarshal(readKey(t, dir, "keys.json"), &envelope); err != nil || !envelope.Development {
		t.Fatalf("generated keys.json is not marked development: %v", err)
	}
	if !strings.HasPrefix(string(readKey(t, dir, "totp.key")), "development:") {
		t.Fatal("generated totp.key is not marked development")
	}
}

func devDir(state, issuer string) string {
	id := sha256.Sum256([]byte(issuer))
	return filepath.Join(state, "authkit", "development", hex.EncodeToString(id[:]))
}

func TestDevelopmentKeysArePerIssuerMarkedAndKeepTOTP(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	dir := devDir(state, localIssuer)

	first := mustBoot(t, bootKeys(t, localIssuer, nil))
	assertDevelopmentKeys(t, dir)
	if first.developmentLines() != 1 || !strings.Contains(first.logs, dir) {
		t.Fatalf("want one INFO line naming %s, got:\n%s", dir, first.logs)
	}
	totp := readKey(t, dir, "totp.key")
	first.owned.Close()

	again := mustBoot(t, bootKeys(t, localIssuer, nil))
	if !bytes.Equal(totp, readKey(t, dir, "totp.key")) {
		t.Fatal("restart regenerated totp.key")
	}
	if again.developmentLines() != 1 || !strings.Contains(again.logs, "generated=[]") {
		t.Fatalf("restart should log reuse, not generation:\n%s", again.logs)
	}

	other := mustBoot(t, bootKeys(t, "http://127.0.0.1:9000", nil))
	if strings.Contains(other.logs, dir) {
		t.Fatal("another loopback issuer shared the directory")
	}
}

func watchKeys(t *testing.T, dir string) keys.Source {
	t.Helper()
	src, err := keys.Watch(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(src.Close)
	return src
}

func TestLoopbackLookalikesNeverGenerate(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	for _, issuer := range []string{"https://10.0.0.5:8443", "https://localhost.example.com"} {
		b := bootKeys(t, issuer, nil)
		if b.err == nil || !strings.Contains(b.err.Error(), "keys.json not found; mount keys.json or provide Deps.KeySource") {
			t.Fatalf("%s: resolveEngineKeys = %v, want a missing keys.json refusal", issuer, b.err)
		}
	}
	if entries, _ := os.ReadDir(state); len(entries) != 0 {
		t.Fatalf("a non-loopback issuer wrote %d files", len(entries))
	}
}

func TestProvisionedKeysAreNeverRegenerated(t *testing.T) {
	t.Setenv("XDG_STATE_HOME", t.TempDir())
	dir := t.TempDir()
	signing := provisionedKeysJSON(t, false)
	writeKey(t, dir, "keys.json", signing)
	writeKey(t, dir, "totp.key", []byte(hex.EncodeToString(make([]byte, 32))))
	src := watchKeys(t, dir)
	if totp, ok := src.(keys.TOTPSource); !ok || len(totp.TOTPKey()) != 32 {
		t.Fatal("keys.Watch does not serve totp.key")
	}
	b := mustBoot(t, bootKeys(t, localIssuer, src))
	if b.developmentLines() != 0 || !bytes.Equal(signing, readKey(t, dir, "keys.json")) {
		t.Fatalf("provisioned keys were replaced or reported as development:\n%s", b.logs)
	}
}

func TestDevelopmentTOTPKeyRefusesRealIssuer(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	mustBoot(t, bootKeys(t, localIssuer, nil))
	dir := devDir(state, localIssuer)
	writeKey(t, dir, "keys.json", provisionedKeysJSON(t, false))
	b := bootKeys(t, productionIssuer, watchKeys(t, dir))
	if b.err == nil || !strings.Contains(b.err.Error(), "development keys cannot sign") {
		t.Fatalf("resolveEngineKeys = %v, want the development totp.key refused", b.err)
	}

	used := mustBoot(t, bootKeys(t, "http://127.0.0.1:4780", watchKeys(t, dir)))
	if used.developmentLines() != 1 {
		t.Fatalf("development totp.key used without its INFO line:\n%s", used.logs)
	}
}

func TestVerifyOnlyGeneratesNothing(t *testing.T) {
	state := t.TempDir()
	t.Setenv("XDG_STATE_HOME", state)
	for _, issuer := range []string{localIssuer, productionIssuer} {
		b := mustBoot(t, bootKeys(t, issuer, keys.Static{}))
		if b.developmentLines() != 0 {
			t.Fatalf("%s: a verify-only source reported development keys", issuer)
		}
	}
	if entries, _ := os.ReadDir(state); len(entries) != 0 {
		t.Fatal("a verify-only source created a development directory")
	}
}
