package privatejwt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestBundledProfilesDeclareProviderReferences(t *testing.T) {
	for _, name := range []string{"kubernetes-login", "privatejwt"} {
		t.Run(name, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("..", "..", "charts", "openshell-credential-bridge", "examples", name+"-profile.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			var example struct {
				Credentials []struct {
					Name string `yaml:"name"`
				} `yaml:"credentials"`
				Annotations map[string]string `yaml:"annotations"`
			}
			if err := yaml.Unmarshal(data, &example); err != nil {
				t.Fatal(err)
			}
			seen := make(map[string]bool)
			for _, cred := range example.Credentials {
				kind := example.Annotations[credentialAnnotation(cred.Name, "kind")]
				if kind != KindPrivateJWTRefresh && kind != KindKubernetesTokenRefresh {
					continue
				}
				ref := example.Annotations[credentialAnnotation(cred.Name, "access_token_ref")]
				if ref == "" || seen[ref] {
					t.Fatalf("missing or duplicate reference on %s", cred.Name)
				}
				seen[ref] = true
				docName := "kubernetes-login.md"
				if name == "privatejwt" {
					docName = "advanced.md"
				}
				doc, err := os.ReadFile(filepath.Join("..", "..", "docs", docName))
				if err != nil || !strings.Contains(string(doc), "="+ref+"'") {
					t.Fatalf("Provider command does not use the example's declared reference: %v", err)
				}
			}
			if len(seen) == 0 {
				t.Fatal("example has no managed token references")
			}
		})
	}
}
