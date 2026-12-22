package test

// Test helper for folder tests: an encrypted get_folders response and a transport that serves it.
// MockFolder cannot build this response because it has no parent, no data and no subfolder keys.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

// foldersFixture is one classic shared folder with two subfolders: one whose key is wrapped with
// AES-GCM (60 bytes) and one wrapped with AES-CBC (64 bytes).
type foldersFixture struct {
	appKey                  []byte
	rootUid, gcmUid, cbcUid string
	rootKey, gcmKey, cbcKey []byte
	response                []byte
}

func newFoldersFixture(t *testing.T) *foldersFixture {
	t.Helper()
	f := &foldersFixture{}
	f.appKey, _ = ksm.GetRandomBytes(32)
	f.rootKey, _ = ksm.GetRandomBytes(32)
	f.gcmKey, _ = ksm.GetRandomBytes(32)
	f.cbcKey, _ = ksm.GetRandomBytes(32)
	f.rootUid, _ = GetRandomUid()
	f.gcmUid, _ = GetRandomUid()
	f.cbcUid, _ = GetRandomUid()

	must := func(b []byte, err error) string {
		if err != nil {
			t.Fatalf("fixture encryption failed: %v", err)
		}
		return ksm.BytesToUrlSafeStr(b)
	}
	name := func(n string) []byte { return []byte(`{"name":"` + n + `"}`) }

	resp, err := json.Marshal(map[string]interface{}{
		"folders": []interface{}{
			map[string]interface{}{
				"folderUid": f.rootUid,
				"folderKey": must(ksm.EncryptAesGcm(f.rootKey, f.appKey)),
				"data":      must(ksm.EncryptAesCbc(name("root"), f.rootKey)),
			},
			map[string]interface{}{
				"folderUid": f.gcmUid,
				"parent":    f.rootUid,
				"folderKey": must(ksm.EncryptAesGcm(f.gcmKey, f.rootKey)),
				"data":      must(ksm.EncryptAesGcm(name("gcm sub"), f.gcmKey)),
			},
			map[string]interface{}{
				"folderUid": f.cbcUid,
				"parent":    f.rootUid,
				"folderKey": must(ksm.EncryptAesCbc(f.cbcKey, f.rootKey)),
				"data":      must(ksm.EncryptAesCbc(name("cbc sub"), f.cbcKey)),
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	f.response = resp
	return f
}

// folderServer answers get_folders with the fixture and records the decrypted JSON body of every
// update_folder request. It reads the transmission key from the shared test Context, which
// PostQuery sets before each request.
type folderServer struct {
	fixture *foldersFixture
	updates []map[string]interface{}
}

func (s *folderServer) RoundTrip(req *http.Request) (*http.Response, error) {
	key := (*Ctx).TransmissionKey.Key
	endpoint := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
	body := []byte{}
	switch endpoint {
	case "get_folders":
		enc, err := ksm.EncryptAesGcm(s.fixture.response, key)
		if err != nil {
			return nil, err
		}
		body = enc
	case "update_folder":
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		plain, err := ksm.Decrypt(raw, key)
		if err != nil {
			return nil, err
		}
		var payload map[string]interface{}
		if err := json.Unmarshal(plain, &payload); err != nil {
			return nil, err
		}
		s.updates = append(s.updates, payload)
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
}

// newFolderServerSM returns a client wired to a folderServer for the fixture.
func newFolderServerSM(f *foldersFixture) (*ksm.SecretsManager, *folderServer) {
	configJson := MockConfig{}.MakeJson(MockConfig{}.MakeConfig(nil, "", ksm.BytesToBase64(f.appKey), ""))
	sm := ksm.NewSecretsManager(&ksm.ClientOptions{Config: ksm.NewMemoryKeyValueStorage(configJson)}, Ctx)
	server := &folderServer{fixture: f}
	(*Ctx).Transport = server
	return sm, server
}
