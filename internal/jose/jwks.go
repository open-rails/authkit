package jose

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"slices"
	"strings"

	"github.com/open-rails/authkit/keys"
)

// ServeJWKS writes ks with the validator a CDN-fronted JWKS needs: an ETag
// on every answer, the 304 included (RFC 7232 requires it there);
// If-None-Match matched per RFC 7232 §3.2 ("*", lists, weak "W/"); and
// nosniff. The route sets its Cache-Control.
func ServeJWKS(w http.ResponseWriter, r *http.Request, ks keys.JWKS) {
	b, _ := json.Marshal(ks)
	sum := sha256.Sum256(b)
	etag := `"` + hex.EncodeToString(sum[:]) + `"`

	h := w.Header()
	h.Set("ETag", etag)
	h.Set("X-Content-Type-Options", "nosniff")
	if inm := r.Header.Get("If-None-Match"); inm != "" && etagMatches(inm, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

// etagMatches is If-None-Match's weak comparison (RFC 7232 §2.3.2).
func etagMatches(ifNoneMatch, etag string) bool {
	ifNoneMatch = strings.TrimSpace(ifNoneMatch)
	if ifNoneMatch == "*" {
		return true
	}
	etag = strings.TrimPrefix(etag, "W/")
	for candidate := range strings.SplitSeq(ifNoneMatch, ",") {
		if strings.TrimPrefix(strings.TrimSpace(candidate), "W/") == etag {
			return true
		}
	}
	return false
}

// JWKS publishes a key source's keys, sorted by kid: each signing key and
// each verify-only key, with the alg it is bound to.
func JWKS(src keys.Source) keys.JWKS {
	pubs := keys.VerificationKeys(src)
	ks := keys.JWKS{Keys: make([]keys.JWK, 0, len(pubs))}
	for _, kid := range slices.Sorted(maps.Keys(pubs)) {
		ks.Keys = append(ks.Keys, keys.PublicJWK(pubs[kid].Key, kid, pubs[kid].Alg))
	}
	return ks
}
