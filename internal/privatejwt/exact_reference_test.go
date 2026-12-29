package privatejwt

import (
	"strings"
	"testing"
)

func TestExactNonemptyReferencesForBothProfileKinds(t *testing.T) {
	cases := []struct{ name, value string }{
		{"unicode", "集群 A / 只读 #1"},
		{"whitespace", " \t exact ref \n"},
		{"only_spaces", "  "},
		{"case", "Team-A-Kube-Token"},
		{"hcv_prefix", "hcv:opaque not a Vault path"},
		{"hcv_transform_looking", "hcv:secret/data/output#base64(token)"},
		{"bridge_prefix", "bridge:"},
		{"long", strings.Repeat("x", 1024)},
	}
	for _, kind := range []string{KindPrivateJWTRefresh, KindKubernetesTokenRefresh} {
		t.Run(kind, func(t *testing.T) {
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					p := testProfile()
					if kind == KindKubernetesTokenRefresh {
						p = loginProfile("https://login.example.com/token")
					}
					p.Annotations[credentialAnnotation("access_token", "access_token_ref")] = tc.value
					contracts, rejected := ParseContracts(p)
					if len(rejected) != 0 || len(contracts) != 1 {
						t.Fatalf("nonempty exact reference rejected: %v", rejected)
					}
					if contracts[0].AccessTokenRef != tc.value {
						t.Fatal("reference was normalized")
					}
				})
			}
		})
	}
}

func TestMissingOrEmptyReferenceDoesNotDefault(t *testing.T) {
	for _, kind := range []string{KindPrivateJWTRefresh, KindKubernetesTokenRefresh} {
		t.Run(kind, func(t *testing.T) {
			for _, missing := range []bool{true, false} {
				name := "empty"
				if missing {
					name = "missing"
				}
				t.Run(name, func(t *testing.T) {
					p := testProfile()
					if kind == KindKubernetesTokenRefresh {
						p = loginProfile("https://login.example.com/token")
					}
					key := credentialAnnotation("access_token", "access_token_ref")
					p.Annotations[key] = ""
					if missing {
						delete(p.Annotations, key)
					}
					contracts, rejected := ParseContracts(p)
					if len(contracts) != 0 || len(rejected) != 1 || !strings.Contains(rejected[0].Error(), "invalid access_token_ref") {
						t.Fatalf("empty or missing reference accepted: %v", rejected)
					}
				})
			}
		})
	}
}
