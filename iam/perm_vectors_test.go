package iam

import (
	"encoding/json"
	"os"
	"testing"
)

// permVector is one case of testdata/perm_vectors.json.
type permVector struct {
	Grant      string `json:"grant"`
	Permission string `json:"permission"`
	Covers     bool   `json:"covers"`
}

func TestPermCoversVectors(t *testing.T) {
	b, err := os.ReadFile("testdata/perm_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors []permVector
	if err := json.Unmarshal(b, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors) == 0 {
		t.Fatal("no vectors")
	}
	for _, v := range vectors {
		if got := (Perm{v.Grant}).Covers(Perm{v.Permission}); got != v.Covers {
			t.Errorf("Perm(%q).Covers(%q) = %v, want %v", v.Grant, v.Permission, got, v.Covers)
		}
	}
}
