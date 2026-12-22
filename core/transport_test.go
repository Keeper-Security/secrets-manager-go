package core

import (
	"errors"
	"net/http"
	"testing"
)

// TestGetTransportEnvProxyFieldSet verifies that when ProxyUrl is empty the
// transport's Proxy field is non-nil so HTTPS_PROXY/HTTP_PROXY env vars are
// honored (KSM-912). Before the fix, &http.Transport{} left Proxy nil.
func TestGetTransportEnvProxyFieldSet(t *testing.T) {
	tr, err := getTransport("", true)
	if err != nil {
		t.Fatalf("getTransport returned error: %v", err)
	}
	if tr.Proxy == nil {
		t.Fatal("transport.Proxy is nil when ProxyUrl is empty; HTTPS_PROXY/HTTP_PROXY env vars will be silently ignored (KSM-912)")
	}
}

// TestGetTransportExplicitProxyUrl verifies that an explicit ProxyUrl is wired
// into the transport and returns the expected proxy for outbound requests.
func TestGetTransportExplicitProxyUrl(t *testing.T) {
	for _, proxyAddr := range []string{
		"http://proxy.example:9999",
		"https://proxy.example",
		"socks5://proxy.example:1080",
		"socks5h://proxy.example:1080",
	} {
		t.Run(proxyAddr, func(t *testing.T) {
			tr, err := getTransport(proxyAddr, true)
			if err != nil {
				t.Fatalf("getTransport returned an error: %v", err)
			}
			if tr == nil || tr.Proxy == nil {
				t.Fatal("expected a transport with a proxy function")
			}

			req, err := http.NewRequest("GET", "https://example.invalid", nil)
			if err != nil {
				t.Fatal(err)
			}
			got, err := tr.Proxy(req)
			if err != nil {
				t.Fatalf("transport.Proxy returned an error: %v", err)
			}
			if got == nil || got.String() != proxyAddr {
				t.Errorf("expected proxy %s, got %v", proxyAddr, got)
			}
		})
	}
}

func TestGetTransportRejectsInvalidProxyScheme(t *testing.T) {
	for _, tc := range []struct {
		name     string
		proxyURL string
	}{
		{"unsupported", "ftp://proxy.example:8080"},
		{"missing", "//proxy.example:8080"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr, err := getTransport(tc.proxyURL, true)
			if tr != nil || !errors.Is(err, errInvalidProxyURL) {
				t.Fatalf("expected no transport and an invalid proxy URL error, got transport: %t, error: %v", tr != nil, err)
			}
		})
	}
}
