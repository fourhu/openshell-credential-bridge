package config

import "testing"

func TestKubernetesLoginDiscovery(t *testing.T) {
	const document = minimal + `gateway:
  caFile: /tls/ca.crt
  clientCertFile: /tls/tls.crt
  clientKeyFile: /tls/tls.key
  serverName: gateway.example.com
`
	cfg, err := loadText(t, document+"kubernetesLogin: {enabled: true}\n")
	if err != nil || !cfg.TokenRefreshEnabled() || cfg.PrivateKeyJWT.Enabled {
		t.Fatalf("independent Kubernetes discovery: %v", err)
	}
	for _, bad := range []string{
		document + "kubernetesLogins: []\n",
		document + "kubernetesLogin: {enabled: true, username: test}\n",
		minimal + "kubernetesLogin: {enabled: true}\n",
		"kubernetesLogin: {enabled: true}\n",
	} {
		if _, err := loadText(t, bad); err == nil {
			t.Fatal("accepted static settings or missing discovery prerequisites")
		}
	}
}
