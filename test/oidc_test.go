package test

// KSM-2088: federated (OIDC) clients. A configuration with authType "oauth" has no private key; each
// request carries an OIDC token encrypted with that request's transmission key as
// "Authorization: EncryptedBearer <base64>". These tests drive the public API through a recording
// transport that decrypts every request with the attempt's transmission key.

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	ksm "github.com/keeper-security/secrets-manager-go/core"
	klog "github.com/keeper-security/secrets-manager-go/core/logger"
)

// ---------------------------------------------------------------- helpers

// fakeJwt returns a token with the shape of a compact signed JWT. The backend checks the
// signature; the SDK only checks the shape.
func fakeJwt(tag string) string {
	enc := func(s string) string { return ksm.BytesToUrlSafeStr([]byte(s)) }
	return enc(`{"alg":"RS256","typ":"JWT"}`) + "." + enc(`{"sub":"`+tag+`"}`) + "." + enc("signature-"+tag)
}

type oidcReq struct {
	Path            string
	Authorization   string
	PublicKeyId     string
	TransmissionKey string
	Token           string                 // decrypted bearer token ("" when not EncryptedBearer)
	Body            map[string]interface{} // decrypted payload
}

// oidcServer answers each request with the next queued reply. A reply is built with the request's
// transmission key, so success replies decrypt in the SDK.
type oidcServer struct {
	t       *testing.T
	ctx     **ksm.Context
	appKey  []byte
	mu      sync.Mutex
	replies []func(tk []byte) (int, []byte)
	reqs    []oidcReq
}

func (s *oidcServer) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tk := (*s.ctx).TransmissionKey.Key
	body, _ := io.ReadAll(r.Body)
	rec := oidcReq{Path: r.URL.Path, Authorization: r.Header.Get("Authorization"), PublicKeyId: r.Header.Get("PublicKeyId"), TransmissionKey: r.Header.Get("TransmissionKey")}
	if plain, err := ksm.Decrypt(body, tk); err == nil {
		_ = json.Unmarshal(plain, &rec.Body)
	} else {
		s.t.Errorf("request body does not decrypt with the attempt's transmission key: %v", err)
	}
	if strings.HasPrefix(rec.Authorization, "EncryptedBearer ") {
		enc := ksm.Base64ToBytes(strings.TrimPrefix(rec.Authorization, "EncryptedBearer "))
		tok, err := ksm.Decrypt(enc, tk)
		if err != nil {
			s.t.Errorf("bearer token does not decrypt with the attempt's transmission key: %v", err)
		}
		rec.Token = string(tok)
	}
	s.reqs = append(s.reqs, rec)
	if len(s.replies) == 0 {
		s.t.Errorf("unexpected request %d to %s", len(s.reqs), r.URL.Path)
		return &http.Response{StatusCode: 599, Status: "599", Body: io.NopCloser(strings.NewReader(`{"error":"test","message":"no reply queued"}`)), Header: http.Header{}, Request: r}, nil
	}
	next := s.replies[0]
	s.replies = s.replies[1:]
	status, data := next(tk)
	return &http.Response{StatusCode: status, Status: fmt.Sprintf("%d", status), Body: io.NopCloser(bytes.NewReader(data)), Header: http.Header{}, Request: r}, nil
}

func (s *oidcServer) reply(f func(tk []byte) (int, []byte)) { s.replies = append(s.replies, f) }

// records queues a get_secret reply with one record.
func (s *oidcServer) records() {
	s.reply(func(tk []byte) (int, []byte) {
		res := NewMockResponse([]byte{}, 200, nil)
		r := res.AddRecord("OIDC Record", "login", "", nil, nil)
		r.Field("login", "", "", "", "oidc-login")
		r.Field("password", "", "", "", "oidc-password")
		enc, err := ksm.EncryptAesGcm([]byte(ksm.DictToJson(res.Dump(s.appKey, nil))), tk)
		if err != nil {
			s.t.Fatal(err)
		}
		return 200, enc
	})
}

func (s *oidcServer) empty() { s.reply(func([]byte) (int, []byte) { return 200, []byte{} }) }

func (s *oidcServer) plain(status int, body string) {
	s.reply(func([]byte) (int, []byte) { return status, []byte(body) })
}

func (s *oidcServer) throttled() { s.plain(403, `{"error":"throttled","message":"throttled"}`) }

func (s *oidcServer) keyRotation(keyId int) {
	s.plain(400, fmt.Sprintf(`{"error":"key","key_id":%d}`, keyId))
}

func newOidcServer(t *testing.T, appKey []byte) *oidcServer {
	c := &ksm.Context{}
	s := &oidcServer{t: t, appKey: appKey}
	c.Transport = s
	c.Sleep = func(time.Duration) {}
	s.ctx = &c
	return s
}

// oidcConfig returns a federated configuration as a JSON object.
func oidcConfig(withOwnerKey bool) (map[string]string, []byte) {
	appKey, _ := ksm.GetRandomBytes(32)
	clientId, _ := ksm.GetRandomBytes(64)
	cfg := map[string]string{
		"hostname": "oidc.example.invalid",
		"clientId": ksm.BytesToBase64(clientId),
		"appKey":   ksm.BytesToBase64(appKey),
		"authType": "oauth",
	}
	if withOwnerKey {
		cfg["appOwnerPublicKey"] = ksm.GetDefaultOwnerPublicKey()
	}
	return cfg, appKey
}

func toJson(cfg map[string]string) string { b, _ := json.Marshal(cfg); return string(b) }

func newOidcSM(t *testing.T, cfg map[string]string, appKey []byte, opts ksm.ClientOptions) (*ksm.SecretsManager, *oidcServer) {
	t.Helper()
	srv := newOidcServer(t, appKey)
	if opts.Config == nil {
		opts.Config = ksm.NewMemoryKeyValueStorage(toJson(cfg))
	}
	sm := ksm.NewSecretsManager(&opts, srv.ctx)
	if sm == nil {
		t.Fatal("NewSecretsManager returned nil for a valid federated configuration")
	}
	return sm, srv
}

// captureLogs sends SDK log output at debug level to a buffer for the test's duration.
func captureLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	old := klog.Writer()
	klog.SetOutput(buf)
	klog.SetLogLevel(klog.DebugLevel)
	t.Cleanup(func() { klog.SetOutput(old); klog.SetLogLevel(klog.WarningLevel) })
	return buf
}

func clearOidcEnv(t *testing.T) {
	t.Setenv(ksm.EnvOidcTokenFile, "")
	t.Setenv(ksm.EnvOidcToken, "")
	t.Setenv("KSM_CONFIG", "")
	t.Setenv("KSM_TOKEN", "")
}

// ---------------------------------------------------------------- request shape

func TestOidcGetSecretsSendsEncryptedBearer(t *testing.T) {
	clearOidcEnv(t)
	cfg, appKey := oidcConfig(true)
	token := fakeJwt("static")
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{OidcToken: token})
	srv.records()

	records, err := sm.GetSecrets(nil)
	if err != nil || len(records) != 1 {
		t.Fatalf("want 1 record, got %d (err %v)", len(records), err)
	}
	if records[0].Password() != "oidc-password" {
		t.Errorf("record did not decrypt with the app key: password %q", records[0].Password())
	}
	rq := srv.reqs[0]
	if !strings.HasPrefix(rq.Authorization, "EncryptedBearer ") {
		t.Fatalf("Authorization = %q, want EncryptedBearer", rq.Authorization)
	}
	if rq.Token != token {
		t.Errorf("decrypted bearer = %q, want the exact token", rq.Token)
	}
	if strings.Contains(rq.Authorization, token) {
		t.Error("the token is sent in the clear")
	}
	if _, found := rq.Body["publicKey"]; found {
		t.Error("an OIDC request must not send publicKey (no binding)")
	}
	if rq.Body["clientId"] != cfg["clientId"] {
		t.Errorf("clientId = %v, want %s", rq.Body["clientId"], cfg["clientId"])
	}
	if rq.PublicKeyId != "10" {
		t.Errorf("PublicKeyId = %q, want the default 10", rq.PublicKeyId)
	}
	if !sm.IsOidcConfig() {
		t.Error("IsOidcConfig() = false for an authType oauth configuration")
	}
}

func TestOidcWritePathsSendEncryptedBearer(t *testing.T) {
	clearOidcEnv(t)
	cfg, appKey := oidcConfig(true)
	token := fakeJwt("writes")
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{OidcToken: token})
	srv.records()
	srv.empty() // update_secret
	srv.plain(200, "")

	records, err := sm.GetSecrets(nil)
	if err != nil {
		t.Fatal(err)
	}
	records[0].SetPassword("new-password")
	if err := sm.Save(records[0]); err != nil {
		t.Fatalf("Save: %v", err)
	}
	for i, rq := range srv.reqs[:2] {
		if rq.Token != token || rq.Body["publicKey"] != nil {
			t.Errorf("request %d (%s): token %q, publicKey %v", i, rq.Path, rq.Token, rq.Body["publicKey"])
		}
	}
	if !strings.HasSuffix(srv.reqs[1].Path, "/update_secret") {
		t.Errorf("second request path = %s, want update_secret", srv.reqs[1].Path)
	}
}

func TestSignatureConfigStillSigns(t *testing.T) {
	clearOidcEnv(t)
	logs := captureLogs(t)
	configJson := MockConfig{}.MakeJson(MockConfig{}.MakeConfig(nil, "", "", ""))
	srv := newOidcServer(t, nil)
	srv.appKey = ksm.Base64ToBytes(ksm.JsonToDict(configJson)["appKey"].(string))
	sm := ksm.NewSecretsManager(&ksm.ClientOptions{Config: ksm.NewMemoryKeyValueStorage(configJson), OidcToken: fakeJwt("ignored")}, srv.ctx)
	srv.records()
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatal(err)
	}
	if a := srv.reqs[0].Authorization; !strings.HasPrefix(a, "Signature ") {
		t.Errorf("Authorization = %q, want Signature for a key-pair configuration", a)
	}
	if !strings.Contains(logs.String(), "not a federated") {
		t.Error("an OIDC token option on a key-pair configuration should log a warning")
	}
	if sm.IsOidcConfig() {
		t.Error("IsOidcConfig() = true for a key-pair configuration")
	}
}

// ---------------------------------------------------------------- token sources and retries

func TestOidcTokenFuncRunsOncePerAttempt(t *testing.T) {
	clearOidcEnv(t)
	cfg, appKey := oidcConfig(true)
	calls := 0
	var issued []string
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{OidcTokenFunc: func() (string, error) {
		calls++
		tok := fakeJwt(fmt.Sprintf("attempt-%d", calls))
		issued = append(issued, tok)
		return "  " + tok + "\n", nil // surrounding whitespace is trimmed
	}})
	srv.throttled()
	srv.keyRotation(12)
	srv.records()

	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatal(err)
	}
	if calls != 3 || len(srv.reqs) != 3 {
		t.Fatalf("want 3 attempts and 3 callback calls, got %d requests and %d calls", len(srv.reqs), calls)
	}
	for i, rq := range srv.reqs {
		if rq.Token != issued[i] {
			t.Errorf("attempt %d sent %q, want the token issued for that attempt", i+1, rq.Token)
		}
	}
	if srv.reqs[2].PublicKeyId != "12" {
		t.Errorf("after rotation PublicKeyId = %q, want 12", srv.reqs[2].PublicKeyId)
	}
	seen := map[string]bool{}
	for i, rq := range srv.reqs {
		if rq.TransmissionKey == "" || seen[rq.TransmissionKey] {
			t.Errorf("attempt %d reused a transmission key (or sent none)", i+1)
		}
		seen[rq.TransmissionKey] = true
	}
}

func TestOidcTokenFileIsReadForEveryRequest(t *testing.T) {
	clearOidcEnv(t)
	dir := t.TempDir()
	// A Kubernetes projected token: <mount>/token -> ..data/token -> ..<timestamp>/token.
	data1 := filepath.Join(dir, "..2026_12_18_01")
	data2 := filepath.Join(dir, "..2026_12_18_02")
	for _, d := range []string{data1, data2} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	tok1, tok2 := fakeJwt("file-1"), fakeJwt("file-2")
	os.WriteFile(filepath.Join(data1, "token"), []byte(tok1+"\n"), 0o600)
	os.WriteFile(filepath.Join(data2, "token"), []byte(tok2), 0o600)
	tokenPath := filepath.Join(dir, "token")
	if runtime.GOOS != "windows" {
		os.Symlink(filepath.Base(data1), filepath.Join(dir, "..data"))
		os.Symlink(filepath.Join("..data", "token"), tokenPath)
	} else {
		os.WriteFile(tokenPath, []byte(tok1), 0o600)
	}
	t.Setenv(ksm.EnvOidcTokenFile, tokenPath)
	t.Setenv(ksm.EnvOidcToken, fakeJwt("env-loses"))

	cfg, appKey := oidcConfig(true)
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{})
	srv.records()
	srv.records()
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatal(err)
	}
	// Rotate the way the kubelet does: swap the ..data link atomically.
	if runtime.GOOS != "windows" {
		tmp := filepath.Join(dir, "..data_tmp")
		os.Symlink(filepath.Base(data2), tmp)
		if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
			t.Fatal(err)
		}
	} else {
		os.WriteFile(tokenPath, []byte(tok2), 0o600)
	}
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatal(err)
	}
	if srv.reqs[0].Token != tok1 || srv.reqs[1].Token != tok2 {
		t.Errorf("tokens sent = %q, %q; want the file content at each request", srv.reqs[0].Token, srv.reqs[1].Token)
	}
}

func TestOidcEnvTokenFallback(t *testing.T) {
	clearOidcEnv(t)
	tok := fakeJwt("env")
	t.Setenv(ksm.EnvOidcToken, "\t"+tok+"\n")
	cfg, appKey := oidcConfig(true)
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{})
	srv.records()
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatal(err)
	}
	if srv.reqs[0].Token != tok {
		t.Errorf("sent %q, want the trimmed KSM_OIDC_TOKEN", srv.reqs[0].Token)
	}
}

func TestOidcOptionWinsOverEnvironment(t *testing.T) {
	clearOidcEnv(t)
	t.Setenv(ksm.EnvOidcToken, fakeJwt("env"))
	file := filepath.Join(t.TempDir(), "token")
	os.WriteFile(file, []byte(fakeJwt("file")), 0o600)
	t.Setenv(ksm.EnvOidcTokenFile, file)
	cfg, appKey := oidcConfig(true)
	tok := fakeJwt("option")
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{OidcToken: tok})
	srv.records()
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatal(err)
	}
	if srv.reqs[0].Token != tok {
		t.Errorf("sent %q, want the OidcToken option", srv.reqs[0].Token)
	}
}

// ---------------------------------------------------------------- guards

func TestOidcConfigGuards(t *testing.T) {
	clearOidcEnv(t)
	base, _ := oidcConfig(true)
	mutate := func(f func(map[string]string)) map[string]string {
		c := map[string]string{}
		for k, v := range base {
			c[k] = v
		}
		f(c)
		return c
	}
	cases := []struct {
		name string
		cfg  map[string]string
		opts ksm.ClientOptions
		want string
	}{
		{"uppercase authType", mutate(func(c map[string]string) { c["authType"] = "OAuth" }), ksm.ClientOptions{}, "must be 'oauth' in lowercase"},
		{"padded authType", mutate(func(c map[string]string) { c["authType"] = " oauth " }), ksm.ClientOptions{}, "must be 'oauth' in lowercase"},
		{"missing clientId", mutate(func(c map[string]string) { delete(c, "clientId") }), ksm.ClientOptions{}, "missing clientId"},
		{"missing appKey", mutate(func(c map[string]string) { delete(c, "appKey") }), ksm.ClientOptions{}, "missing appKey"},
		{"one-time token", base, ksm.ClientOptions{Token: "US:abcdefghijklmnop"}, "one-time access token cannot be used"},
		{"both token options", base, ksm.ClientOptions{OidcToken: fakeJwt("a"), OidcTokenFunc: func() (string, error) { return fakeJwt("b"), nil }}, "not both"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureLogs(t)
			srv := newOidcServer(t, nil)
			tc.opts.Config = ksm.NewMemoryKeyValueStorage(toJson(tc.cfg))
			if sm := ksm.NewSecretsManager(&tc.opts, srv.ctx); sm != nil {
				t.Fatal("NewSecretsManager should refuse this configuration")
			}
			if !strings.Contains(logs.String(), tc.want) {
				t.Errorf("log does not contain %q:\n%s", tc.want, logs.String())
			}
			if len(srv.reqs) != 0 {
				t.Error("no request may be sent")
			}
		})
	}
}

func TestOidcTokenGuardsFailBeforeAnyRequest(t *testing.T) {
	longToken := strings.Repeat("a", ksm.OidcTokenMaxLength) + ".b.c"
	cases := []struct {
		name string
		opts ksm.ClientOptions
		env  map[string]string
		want string
	}{
		{"no source", ksm.ClientOptions{}, nil, "no OIDC token source is configured"},
		{"func error", ksm.ClientOptions{OidcTokenFunc: func() (string, error) { return "", errors.New("idp down") }}, nil, "ClientOptions.OidcTokenFunc callback failed: idp down"},
		{"func empty", ksm.ClientOptions{OidcTokenFunc: func() (string, error) { return "  ", nil }}, nil, "from ClientOptions.OidcTokenFunc is empty"},
		{"not a JWT", ksm.ClientOptions{OidcToken: "not-a-jwt"}, nil, "from ClientOptions.OidcToken is not a signed JWT"},
		{"two parts", ksm.ClientOptions{OidcToken: "aaa.bbb"}, nil, "is not a signed JWT"},
		{"bad characters", ksm.ClientOptions{OidcToken: "aa+a.bbb.c/c"}, nil, "is not a signed JWT"},
		{"too long", ksm.ClientOptions{OidcToken: longToken}, nil, "at most 16384 characters"},
		{"env not a JWT", ksm.ClientOptions{}, map[string]string{ksm.EnvOidcToken: "plain-secret"}, "from KSM_OIDC_TOKEN is not a signed JWT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearOidcEnv(t)
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			cfg, appKey := oidcConfig(true)
			sm, srv := newOidcSM(t, cfg, appKey, tc.opts)
			_, err := sm.GetSecrets(nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
			if len(srv.reqs) != 0 {
				t.Errorf("%d request(s) sent; a token guard must fail before any request", len(srv.reqs))
			}
			if tc.opts.OidcToken != "" && strings.Contains(err.Error(), tc.opts.OidcToken) {
				t.Error("the error contains the token")
			}
		})
	}
	t.Run("no source is errors.Is", func(t *testing.T) {
		clearOidcEnv(t)
		cfg, appKey := oidcConfig(true)
		sm, _ := newOidcSM(t, cfg, appKey, ksm.ClientOptions{})
		if _, err := sm.GetSecrets(nil); !errors.Is(err, ksm.ErrOidcNoTokenSource) {
			t.Errorf("err = %v, want errors.Is ErrOidcNoTokenSource", err)
		}
	})
}

func TestOidcTokenFileGuards(t *testing.T) {
	dir := t.TempDir()
	secretName := filepath.Join(dir, "very-secret-path-name")
	big := filepath.Join(dir, "big")
	os.WriteFile(big, []byte(strings.Repeat("a", ksm.OidcTokenMaxLength)+"\n"), 0o600)
	exact := filepath.Join(dir, "exact")
	exactTok := strings.Repeat("a", ksm.OidcTokenMaxLength-4) + ".b.c"
	os.WriteFile(exact, []byte(exactTok), 0o600)
	empty := filepath.Join(dir, "empty")
	os.WriteFile(empty, []byte(" \n"), 0o600)

	cases := []struct {
		name, path, want string
	}{
		{"missing file", secretName, "KSM_OIDC_TOKEN_FILE does not exist"},
		{"directory", dir, "KSM_OIDC_TOKEN_FILE is not a regular file"},
		{"too large including the line end", big, "larger than 16384 bytes"},
		{"empty", empty, "from KSM_OIDC_TOKEN_FILE is empty"},
	}
	if runtime.GOOS != "windows" {
		fifo := filepath.Join(dir, "fifo")
		if err := makeFifo(fifo); err == nil {
			cases = append(cases, struct{ name, path, want string }{"fifo", fifo, "is not a regular file"})
		}
		unreadable := filepath.Join(dir, "unreadable")
		os.WriteFile(unreadable, []byte(fakeJwt("x")), 0o000)
		if os.Geteuid() != 0 {
			cases = append(cases, struct{ name, path, want string }{"unreadable", unreadable, "permission denied"})
		}
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearOidcEnv(t)
			t.Setenv(ksm.EnvOidcTokenFile, tc.path)
			t.Setenv(ksm.EnvOidcToken, fakeJwt("must-not-fall-back"))
			cfg, appKey := oidcConfig(true)
			sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{})
			done := make(chan error, 1)
			go func() { _, err := sm.GetSecrets(nil); done <- err }()
			var err error
			select {
			case err = <-done:
			case <-time.After(10 * time.Second):
				t.Fatal("GetSecrets blocked reading the token file")
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to contain %q", err, tc.want)
			}
			if strings.Contains(err.Error(), dir) || strings.Contains(err.Error(), "very-secret-path-name") {
				t.Errorf("the error contains the path: %v", err)
			}
			if len(srv.reqs) != 0 {
				t.Errorf("%d request(s) sent; a bad token file must not fall back to KSM_OIDC_TOKEN", len(srv.reqs))
			}
		})
	}
	t.Run("exactly the limit", func(t *testing.T) {
		clearOidcEnv(t)
		t.Setenv(ksm.EnvOidcTokenFile, exact)
		cfg, appKey := oidcConfig(true)
		sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{})
		srv.records()
		if _, err := sm.GetSecrets(nil); err != nil {
			t.Fatalf("a %d-byte token file should be accepted: %v", ksm.OidcTokenMaxLength, err)
		}
		if srv.reqs[0].Token != exactTok {
			t.Error("the token sent differs from the file content")
		}
	})
}

// ---------------------------------------------------------------- server errors

func TestOidcServerRejectionsAreReported(t *testing.T) {
	cases := []struct {
		status int
		body   string
		hint   string
	}{
		{403, `{"error":"access_denied","message":"Token is invalid"}`, "issuer, subject, audience"},
		{500, `{"error":"unknown","message":"Unable to verify token"}`, "signing keys"},
		{403, `{"error":"access_denied","message":"Federated authentication is not available"}`, "not enabled on this Keeper server"},
		{403, `{"error":"access_denied","message":"Federated authentication is only allowed for general clients"}`, "Keeper administrator"},
		{403, `{"error":"access_denied","message":"Unable to validate Keeper application access"}`, ""},
	}
	for _, tc := range cases {
		t.Run(tc.body, func(t *testing.T) {
			clearOidcEnv(t)
			logs := captureLogs(t)
			cfg, appKey := oidcConfig(true)
			tok := fakeJwt("rejected")
			sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{OidcToken: tok})
			srv.plain(tc.status, tc.body)
			_, err := sm.GetSecrets(nil)
			var oe *ksm.OidcRequestError
			if !errors.As(err, &oe) {
				t.Fatalf("err = %v, want *OidcRequestError", err)
			}
			var khe *ksm.KeeperHTTPError
			if !errors.As(err, &khe) || khe.StatusCode != tc.status {
				t.Errorf("errors.As KeeperHTTPError = %v (status %v), want status %d", khe, khe, tc.status)
			}
			if oe.TokenSource != "ClientOptions.OidcToken" || !strings.Contains(err.Error(), "the token from ClientOptions.OidcToken") {
				t.Errorf("error does not name the token source: %v", err)
			}
			if tc.hint != "" && !strings.Contains(err.Error(), tc.hint) {
				t.Errorf("error %q lacks hint %q", err, tc.hint)
			}
			for _, part := range append([]string{tok}, strings.Split(tok, ".")...) {
				if strings.Contains(err.Error(), part) || strings.Contains(logs.String(), part) {
					t.Fatalf("token part %q leaked into the error or the log", part)
				}
			}
		})
	}
}

func TestOidcThrottleExhaustedDoesNotLeakToken(t *testing.T) {
	clearOidcEnv(t)
	logs := captureLogs(t)
	cfg, appKey := oidcConfig(true)
	tok := fakeJwt("throttle")
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{OidcToken: tok})
	for i := 0; i < 6; i++ {
		srv.throttled()
	}
	_, err := sm.GetSecrets(nil)
	if !errors.Is(err, ksm.ErrThrottled) {
		t.Fatalf("err = %v, want ErrThrottled", err)
	}
	for _, rq := range srv.reqs {
		if rq.Token != tok {
			t.Error("every throttle retry must carry the token")
		}
	}
	for _, part := range strings.Split(tok, ".") {
		if strings.Contains(logs.String(), part) || strings.Contains(err.Error(), part) {
			t.Fatalf("token part %q leaked", part)
		}
	}
}

// ---------------------------------------------------------------- server key id

func TestOidcKeyRotationOnReadOnlyConfigFile(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	clearOidcEnv(t)
	logs := captureLogs(t)
	cfg, appKey := oidcConfig(true)
	dir := t.TempDir()
	path := filepath.Join(dir, "ksm-config.json")
	os.WriteFile(path, []byte(toJson(cfg)), 0o400)
	os.Chmod(dir, 0o500) // like a Secret volume: read-only
	t.Cleanup(func() { os.Chmod(dir, 0o700) })
	before, _ := os.ReadFile(path)

	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{Config: ksm.NewFileKeyValueStorage(path), OidcToken: fakeJwt("ro")})
	srv.keyRotation(15)
	srv.records()
	srv.records()
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatalf("first call: %v", err)
	}
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatalf("second call: %v", err)
	}
	if len(srv.reqs) != 3 {
		t.Fatalf("want 3 requests (rotation retry once, then reuse the id), got %d", len(srv.reqs))
	}
	if srv.reqs[1].PublicKeyId != "15" || srv.reqs[2].PublicKeyId != "15" {
		t.Errorf("key ids after rotation = %s, %s; want 15 kept in memory", srv.reqs[1].PublicKeyId, srv.reqs[2].PublicKeyId)
	}
	if c := strings.Count(logs.String(), "keeps the id in memory"); c != 1 {
		t.Errorf("want one in-memory key id warning, got %d", c)
	}
	// One write attempt is expected: the rotation tries to save the new id once, then keeps it in
	// memory. Nothing else may write (no default key id, no per-request writes).
	if c := strings.Count(logs.String(), "Error writing JSON configuration file"); c > 1 {
		t.Errorf("the SDK tried to write the read-only federated configuration %d times, want at most 1 (the rotation)", c)
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Error("the read-only configuration file changed")
	}
}

func TestOidcFileConfigKeepsAuthTypeAndGainsNoKeys(t *testing.T) {
	clearOidcEnv(t)
	cfg, appKey := oidcConfig(true)
	path := filepath.Join(t.TempDir(), "ksm-config.json")
	os.WriteFile(path, []byte(toJson(cfg)), 0o600)
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{Config: ksm.NewFileKeyValueStorage(path), OidcToken: fakeJwt("rw")})
	srv.keyRotation(9)
	srv.records()
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatal(err)
	}
	var saved map[string]string
	b, _ := os.ReadFile(path)
	if err := json.Unmarshal(b, &saved); err != nil {
		t.Fatal(err)
	}
	if saved["authType"] != "oauth" || saved["serverPublicKeyId"] != "9" {
		t.Errorf("saved config: authType=%q serverPublicKeyId=%q", saved["authType"], saved["serverPublicKeyId"])
	}
	for _, k := range []string{"privateKey", "clientKey", "publicKey"} {
		if _, found := saved[k]; found {
			t.Errorf("the federated config gained %s", k)
		}
	}
}

func TestKeyRotationLoopIsCapped(t *testing.T) {
	clearOidcEnv(t)
	cfg, appKey := oidcConfig(true)
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{OidcToken: fakeJwt("loop")})
	for i := 0; i < 10; i++ {
		srv.keyRotation(11 + i%2)
	}
	_, err := sm.GetSecrets(nil)
	if err == nil || !strings.Contains(err.Error(), "rotation did not complete") {
		t.Fatalf("err = %v, want the rotation cap error", err)
	}
	if len(srv.reqs) != 4 {
		t.Errorf("want 4 requests (1 + 3 rotation retries), got %d", len(srv.reqs))
	}
}

// ---------------------------------------------------------------- config sources and owner key

func TestOidcConfigFromKsmConfigEnvironment(t *testing.T) {
	clearOidcEnv(t)
	cfg, appKey := oidcConfig(true)
	t.Setenv("KSM_CONFIG", ksm.BytesToBase64([]byte(toJson(cfg))))
	tok := fakeJwt("ksm-config")
	srv := newOidcServer(t, appKey)
	sm := ksm.NewSecretsManager(&ksm.ClientOptions{OidcToken: tok}, srv.ctx)
	if sm == nil || !sm.IsOidcConfig() {
		t.Fatal("a base64 KSM_CONFIG with authType oauth must load as a federated configuration")
	}
	srv.records()
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatal(err)
	}
	if srv.reqs[0].Token != tok {
		t.Error("the request does not carry the token")
	}
}

func TestOidcMissingOwnerKey(t *testing.T) {
	clearOidcEnv(t)
	logs := captureLogs(t)
	cfg, appKey := oidcConfig(false)
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{OidcToken: fakeJwt("no-owner")})
	if c := strings.Count(logs.String(), "has no appOwnerPublicKey"); c != 1 {
		t.Errorf("want one owner key warning, got %d", c)
	}
	srv.records()
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatalf("reads must work without appOwnerPublicKey: %v", err)
	}
	// CreateSecretWithRecordData uses get_secret if get_folders does not list the folder.
	srv.reply(func(tk []byte) (int, []byte) {
		enc, err := ksm.EncryptAesGcm([]byte(`{"folders":[]}`), tk)
		if err != nil {
			t.Fatal(err)
		}
		return 200, enc
	})
	srv.reply(func(tk []byte) (int, []byte) {
		res := NewMockResponse([]byte{}, 200, nil)
		res.AddFolder("someFolderUid", nil)
		enc, _ := ksm.EncryptAesGcm([]byte(ksm.DictToJson(res.Dump(appKey, nil))), tk)
		return 200, enc
	})
	_, err := sm.CreateSecretWithRecordData("", "someFolderUid", ksm.NewRecordCreate("login", "x"))
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "owner") {
		t.Errorf("create without appOwnerPublicKey: err = %v, want an owner key error", err)
	}
}

// ---------------------------------------------------------------- review follow-ups

// readOnlyConfig writes cfg to a read-only file in a read-only directory, like a mounted Secret.
func readOnlyConfig(t *testing.T, cfg map[string]string) (path string, makeWritable func()) {
	t.Helper()
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs POSIX permissions and a non-root user")
	}
	dir := t.TempDir()
	path = filepath.Join(dir, "ksm-config.json")
	os.WriteFile(path, []byte(toJson(cfg)), 0o400)
	os.Chmod(dir, 0o500)
	makeWritable = func() { os.Chmod(dir, 0o700); os.Chmod(path, 0o600) }
	t.Cleanup(makeWritable)
	return path, makeWritable
}

func TestOidcUnknownStoredKeyIdOnReadOnlyConfig(t *testing.T) {
	clearOidcEnv(t)
	logs := captureLogs(t)
	cfg, appKey := oidcConfig(true)
	cfg["serverPublicKeyId"] = "99" // written by a newer SDK, say
	path, _ := readOnlyConfig(t, cfg)
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{Config: ksm.NewFileKeyValueStorage(path), OidcToken: fakeJwt("unknown-id")})
	srv.records()
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatalf("an unknown stored key id must fall back to the default: %v", err)
	}
	if srv.reqs[0].PublicKeyId != "10" {
		t.Errorf("PublicKeyId = %q, want the default 10", srv.reqs[0].PublicKeyId)
	}
	if strings.Contains(logs.String(), "Error writing JSON configuration file") {
		t.Error("the SDK tried to write the read-only federated configuration")
	}
}

func TestOidcStoredKeyIdWinsAfterUnsavedRotation(t *testing.T) {
	clearOidcEnv(t)
	cfg, appKey := oidcConfig(true)
	path, makeWritable := readOnlyConfig(t, cfg)
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{Config: ksm.NewFileKeyValueStorage(path), OidcToken: fakeJwt("stored-wins")})
	srv.keyRotation(15)
	srv.records()
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatal(err)
	}
	// The Secret is updated (say, by an operator) with another key id: that id now wins over
	// the one kept in memory.
	makeWritable()
	cfg["serverPublicKeyId"] = "13"
	os.WriteFile(path, []byte(toJson(cfg)), 0o600)
	srv.records()
	if _, err := sm.GetSecrets(nil); err != nil {
		t.Fatal(err)
	}
	if got := srv.reqs[2].PublicKeyId; got != "13" {
		t.Errorf("PublicKeyId after the stored id changed = %q, want 13", got)
	}
}

func TestKeyRotationLoopIsCappedForSignatureConfigs(t *testing.T) {
	clearOidcEnv(t)
	configJson := MockConfig{}.MakeJson(MockConfig{}.MakeConfig(nil, "", "", ""))
	srv := newOidcServer(t, nil)
	sm := ksm.NewSecretsManager(&ksm.ClientOptions{Config: ksm.NewMemoryKeyValueStorage(configJson)}, srv.ctx)
	for i := 0; i < 10; i++ {
		srv.keyRotation(11 + i%2)
	}
	_, err := sm.GetSecrets(nil)
	if err == nil || !strings.Contains(err.Error(), "rotation did not complete") {
		t.Fatalf("err = %v, want the rotation cap error", err)
	}
	if len(srv.reqs) != 4 {
		t.Errorf("want 4 requests (1 + 3 rotation retries), got %d", len(srv.reqs))
	}
	for _, rq := range srv.reqs {
		if !strings.HasPrefix(rq.Authorization, "Signature ") {
			t.Fatal("a key-pair config must keep signing")
		}
	}
}

func TestOidcOneTimeTokenIsNotWrittenToTheConfig(t *testing.T) {
	clearOidcEnv(t)
	cfg, _ := oidcConfig(true)
	path := filepath.Join(t.TempDir(), "ksm-config.json")
	os.WriteFile(path, []byte(toJson(cfg)), 0o600)
	before, _ := os.ReadFile(path)
	srv := newOidcServer(t, nil)
	if sm := ksm.NewSecretsManager(&ksm.ClientOptions{Config: ksm.NewFileKeyValueStorage(path), Token: "US:abcdefghijklmnopqrstuvwxyz012345", Hostname: "x.example"}, srv.ctx); sm != nil {
		t.Fatal("a one-time token must be refused for a federated configuration")
	}
	after, _ := os.ReadFile(path)
	if !bytes.Equal(before, after) {
		t.Errorf("the configuration changed: %s", after)
	}
}

func TestOidcRequestErrorNilSafe(t *testing.T) {
	e := &ksm.OidcRequestError{TokenSource: "x"}
	if e.Unwrap() != nil {
		t.Error("Unwrap of an empty OidcRequestError must be a nil interface")
	}
	if !strings.Contains(e.Error(), "the token from x") {
		t.Errorf("Error() = %q", e.Error())
	}
}

func TestOidcOversizedHeaderHint(t *testing.T) {
	clearOidcEnv(t)
	cfg, appKey := oidcConfig(true)
	sm, srv := newOidcSM(t, cfg, appKey, ksm.ClientOptions{OidcToken: fakeJwt("big")})
	srv.plain(400, "<html><body>400 Request Header Or Cookie Too Large</body></html>")
	_, err := sm.GetSecrets(nil)
	if err == nil || !strings.Contains(err.Error(), "headers are too large") {
		t.Errorf("err = %v, want the header-size hint", err)
	}
}
