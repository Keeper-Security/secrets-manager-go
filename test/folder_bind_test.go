package test

// KSM-1048: GetFolders as the first call on a freshly bound application. The server finishes the
// binding only when the client sends one more request without its public key, so the tests script
// a server that refuses a write until that second request has arrived.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

// bindServer plays the server side of a first-call bind for the folder fixture.
type bindServer struct {
	fixture      *foldersFixture
	clientKey    []byte
	getFolders   []map[string]interface{} // decrypted get_folders payloads, in order
	bindFinished bool                     // set by the get_folders request that has no public key
}

func (s *bindServer) RoundTrip(req *http.Request) (*http.Response, error) {
	key := (*Ctx).TransmissionKey.Key
	endpoint := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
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

	status, body := 200, []byte{}
	switch endpoint {
	case "get_folders":
		s.getFolders = append(s.getFolders, payload)
		response := s.fixture.response
		if publicKey, _ := payload["publicKey"].(string); publicKey != "" {
			encryptedAppKey, err := ksm.EncryptAesGcm(s.fixture.appKey, s.clientKey)
			if err != nil {
				return nil, err
			}
			var resp map[string]interface{}
			json.Unmarshal(s.fixture.response, &resp)
			resp["encryptedAppKey"] = ksm.BytesToUrlSafeStr(encryptedAppKey)
			response, _ = json.Marshal(resp)
		} else {
			s.bindFinished = true
		}
		if body, err = ksm.EncryptAesGcm(response, key); err != nil {
			return nil, err
		}
	case "create_folder":
		if !s.bindFinished {
			status, body = 400, []byte(`{"error":"bad_request","message":"binding is not complete"}`)
		}
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
}

// newJustBoundSM returns a client whose config has a client key and no app key, wired to a
// bindServer for a fresh fixture.
func newJustBoundSM(t *testing.T) (*ksm.SecretsManager, ksm.IKeyValueStorage, *foldersFixture, *bindServer) {
	t.Helper()
	f := newFoldersFixture(t)
	configJson := MockConfig{}.MakeJson(MockConfig{}.MakeConfig([]string{"appKey"}, "", "", ""))
	config := ksm.NewMemoryKeyValueStorage(configJson)
	sm := ksm.NewSecretsManager(&ksm.ClientOptions{Config: config}, Ctx)
	// MakeConfig drops the client key when it sets the app key, so the test sets its own after the
	// client is built (building the client also drops it when an app key exists).
	clientKey, _ := ksm.GetRandomBytes(32)
	config.Set(ksm.KEY_CLIENT_KEY, ksm.BytesToUrlSafeStr(clientKey))
	server := &bindServer{fixture: f, clientKey: clientKey}
	(*Ctx).Transport = server
	return sm, config, f, server
}

func requireBoundFolders(t *testing.T, folders []*ksm.KeeperFolder, f *foldersFixture) {
	t.Helper()
	if len(folders) != 3 {
		t.Fatalf("want 3 folders, got %d", len(folders))
	}
	for _, uid := range []string{f.rootUid, f.gcmUid, f.cbcUid} {
		if findFolder(folders, uid) == nil {
			t.Errorf("folder %s was not returned", uid)
		}
	}
}

// KSM-1048 AC1 and AC3: GetFolders as the first call returns the folders, stores the app key,
// drops the client key, and sends one more get_folders request without the public key. The same
// storage then serves a second client with a single request.
func TestGetFoldersFirstCallBindsAndFinishesBind(t *testing.T) {
	defer ResetMockResponseQueue()
	sm, config, f, server := newJustBoundSM(t)

	folders, err := sm.GetFolders()
	if err != nil {
		t.Fatalf("GetFolders as the first call failed: %v", err)
	}
	requireBoundFolders(t, folders, f)

	if len(server.getFolders) != 2 {
		t.Fatalf("want 2 get_folders requests, got %d", len(server.getFolders))
	}
	if pk, _ := server.getFolders[0]["publicKey"].(string); pk == "" {
		t.Error("the first request must carry the public key")
	}
	if pk, _ := server.getFolders[1]["publicKey"].(string); pk != "" {
		t.Error("the second request must not carry the public key")
	}
	if string(ksm.Base64ToBytes(config.Get(ksm.KEY_APP_KEY))) != string(f.appKey) {
		t.Error("the app key was not stored")
	}
	if config.Get(ksm.KEY_CLIENT_KEY) != "" {
		t.Error("the client key was not removed")
	}

	second := ksm.NewSecretsManager(&ksm.ClientOptions{Config: config}, Ctx)
	folders, err = second.GetFolders()
	if err != nil {
		t.Fatalf("second GetFolders on the same storage failed: %v", err)
	}
	requireBoundFolders(t, folders, f)
	if len(server.getFolders) != 3 {
		t.Errorf("the second call must send one request, total want 3, got %d", len(server.getFolders))
	}
}

// KSM-1048 AC2: a write straight after the first GetFolders call works with no other read in
// between. CreateFolder is the write used because it takes the folders GetFolders returned.
func TestWriteAfterFirstGetFoldersWorks(t *testing.T) {
	defer ResetMockResponseQueue()
	sm, _, f, _ := newJustBoundSM(t)

	folders, err := sm.GetFolders()
	if err != nil {
		t.Fatalf("GetFolders as the first call failed: %v", err)
	}
	if _, err := sm.CreateFolder(ksm.CreateOptions{FolderUid: f.rootUid}, "after bind", folders); err != nil {
		t.Fatalf("CreateFolder right after the first GetFolders failed: %v", err)
	}
}
