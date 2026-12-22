package core

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	klog "github.com/keeper-security/secrets-manager-go/core/logger"
)

func TestGetTransportRejectsProxyWithoutHostname(t *testing.T) {
	transport, err := getTransport("http://:8080", true)
	if transport != nil || !errors.Is(err, errInvalidProxyURL) {
		t.Fatalf("expected an invalid proxy URL error and no transport, got %v and %v", err, transport)
	}
}

// Both values carry the password "s3cret" and fail url.Parse.
// A parsed URL with an empty Host (for example "proxy.corp:8080") is not tested
// here: the transport already refuses it, so those cases pass without the fix.
var badProxyUrls = map[string]string{
	"invalid escape": "http://user:s3cret@proxy.corp:8080/%zz",
	"missing scheme": "://user:s3cret@proxy.corp:8080",
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	prev := klog.Writer()
	klog.SetOutput(&buf)
	t.Cleanup(func() { klog.SetOutput(prev) })
	return &buf
}

func countingServer(t *testing.T) (*httptest.Server, *int32) {
	t.Helper()
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func assertNoSecret(t *testing.T, where, text string) {
	t.Helper()
	if strings.Contains(text, "s3cret") {
		t.Errorf("%s contains the proxy password: %q", where, text)
	}
}

func TestPostFunctionRejectsInvalidProxyUrl(t *testing.T) {
	for name, proxy := range badProxyUrls {
		t.Run(name, func(t *testing.T) {
			logs := captureLog(t)
			srv, hits := countingServer(t)
			sm := &SecretsManager{ProxyUrl: proxy}

			_, err := sm.PostFunction(srv.URL,
				&TransmissionKey{PublicKeyId: "1", EncryptedKey: []byte{1}},
				&EncryptedPayload{EncryptedPayload: []byte{1}, Signature: []byte{1}},
				true)

			if err == nil {
				t.Fatal("expected an error for an invalid ProxyUrl, got nil")
			}
			if got := atomic.LoadInt32(hits); got != 0 {
				t.Errorf("request reached the server directly %d time(s); it must not leave the client", got)
			}
			assertNoSecret(t, "error", err.Error())
			assertNoSecret(t, "log", logs.String())
		})
	}
}

func TestFileUploadRejectsInvalidProxyUrl(t *testing.T) {
	for name, proxy := range badProxyUrls {
		t.Run(name, func(t *testing.T) {
			logs := captureLog(t)
			srv, hits := countingServer(t)
			sm := &SecretsManager{ProxyUrl: proxy}

			err := sm.fileUpload(srv.URL, `{}`, http.StatusOK, []byte("data"))

			if err == nil {
				t.Fatal("expected an error for an invalid ProxyUrl, got nil")
			}
			if got := atomic.LoadInt32(hits); got != 0 {
				t.Errorf("upload reached the server directly %d time(s); it must not leave the client", got)
			}
			assertNoSecret(t, "error", err.Error())
			assertNoSecret(t, "log", logs.String())
		})
	}
}
