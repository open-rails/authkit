package password

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	defaultHIBPBaseURL = "https://api.pwnedpasswords.com/range/"
	defaultHIBPTimeout = 3 * time.Second
	maxHIBPBodyBytes   = 1 << 20 // 1 MiB safety cap
)

// BreachChecker reports whether a candidate plaintext password appears in a
// known breach corpus. Returning (false, err) lets callers fail open when an
// upstream breach lookup service is temporarily unreachable.
type BreachChecker func(ctx context.Context, password string) (compromised bool, err error)

// HIBPConfig configures a Have I Been Pwned k-anonymity range checker.
type HIBPConfig struct {
	// BaseURL defaults to https://api.pwnedpasswords.com/range/.
	BaseURL string
	// Client defaults to an HTTP client with a 3-second timeout.
	Client *http.Client
	// Threshold is the minimum breach occurrence count before rejecting (default 1).
	Threshold int
}

// NewHIBPChecker returns a k-anonymity BreachChecker that sends only the first
// 5 uppercase SHA-1 hex characters of the candidate password with Add-Padding: true.
// Network errors and non-200 responses return (false, err) so callers fail open
// rather than locking users out of password resets during an upstream outage.
func NewHIBPChecker(cfg HIBPConfig) BreachChecker {
	baseURL := strings.TrimSpace(cfg.BaseURL)
	if baseURL == "" {
		baseURL = defaultHIBPBaseURL
	}
	if !strings.HasSuffix(baseURL, "/") {
		baseURL += "/"
	}
	client := cfg.Client
	if client == nil {
		client = &http.Client{Timeout: defaultHIBPTimeout}
	}
	threshold := cfg.Threshold
	if threshold <= 0 {
		threshold = 1
	}

	return func(ctx context.Context, pw string) (bool, error) {
		if pw == "" {
			return false, nil
		}
		sum := sha1.Sum([]byte(pw))
		fullHex := strings.ToUpper(hex.EncodeToString(sum[:]))
		prefix, suffix := fullHex[:5], fullHex[5:]

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+prefix, nil)
		if err != nil {
			return false, err
		}
		req.Header.Set("Add-Padding", "true")
		req.Header.Set("User-Agent", "openrails-authkit")

		resp, err := client.Do(req)
		if err != nil {
			return false, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return false, fmt.Errorf("hibp: unexpected HTTP %d", resp.StatusCode)
		}
		raw, err := io.ReadAll(io.LimitReader(resp.Body, maxHIBPBodyBytes))
		if err != nil {
			return false, err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			colon := strings.IndexByte(line, ':')
			if colon <= 0 {
				continue
			}
			if !strings.EqualFold(line[:colon], suffix) {
				continue
			}
			count, err := strconv.Atoi(strings.TrimSpace(line[colon+1:]))
			if err == nil && count >= threshold {
				return true, nil
			}
		}
		return false, nil
	}
}
