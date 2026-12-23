package observe

import (
	"strings"
	"testing"
)

func TestSafeLabel(t *testing.T) {
	for _, bad := range []string{"", strings.Repeat("x", 129), "hcv:secret/data/key#pem", "Bearer token", "pem\ncontents", "https://vault/path?token=x"} {
		if SafeLabel(bad) != "redacted" {
			t.Fatal("unsafe label accepted")
		}
	}
	if SafeLabel("private_key.pem") != "private_key.pem" {
		t.Fatal("valid field hidden")
	}
}
