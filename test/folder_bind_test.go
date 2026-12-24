package test

// These tests check that the first GetFolders call finishes the bind.
// The mock server rejects writes until it gets a request without the public key.

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

// bindServer plays the server side of a first-call bind for the folder fixture.
type bindServer struct {
	fixture             *foldersFixture
	clientKey           []byte
	repeatAppKey        bool
	finishResponse      []byte
	finishCiphertext    bool
	finishError         error
	completeBeforeError bool
	getFolders          []map[string]interface{}
	getSecrets          []map[string]interface{}
	writeCount          int
	bindFinished        bool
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
	case "get_folders", "get_secret":
		if endpoint == "get_folders" {
			s.getFolders = append(s.getFolders, payload)
		} else {
			s.getSecrets = append(s.getSecrets, payload)
		}
		response := s.fixture.response
		encryptResponse := true
		if publicKey, _ := payload["publicKey"].(string); s.repeatAppKey || publicKey != "" {
			encryptedAppKey, err := ksm.EncryptAesGcm(s.fixture.appKey, s.clientKey)
			if err != nil {
				return nil, err
			}
			var resp map[string]interface{}
			json.Unmarshal(s.fixture.response, &resp)
			resp["encryptedAppKey"] = ksm.BytesToUrlSafeStr(encryptedAppKey)
			response, _ = json.Marshal(resp)
		} else {
			if s.finishError != nil {
				s.bindFinished = s.bindFinished || s.completeBeforeError
				return nil, s.finishError
			}
			s.bindFinished = true
			if len(s.getFolders)+len(s.getSecrets) == 2 && s.finishResponse != nil {
				response = s.finishResponse
				encryptResponse = !s.finishCiphertext
			}
		}
		if !encryptResponse {
			body = response
		} else if len(response) > 0 {
			if body, err = ksm.EncryptAesGcm(response, key); err != nil {
				return nil, err
			}
		}
	case "create_folder", "finalize_secret_update":
		s.writeCount++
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

// The first GetFolders call saves the app key and removes the client key.
// It also sends one more request without the public key.
// A second client with the same configuration sends only one request.
func TestGetFoldersFirstCallBindsAndFinishesBind(t *testing.T) {
	defer ResetMockResponseQueue()
	sm, config, f, server := newJustBoundSM(t)
	var reply struct {
		Folders []json.RawMessage `json:"folders"`
	}
	if err := json.Unmarshal(f.response, &reply); err != nil {
		t.Fatal(err)
	}
	reply.Folders = reply.Folders[:1]
	server.finishResponse, _ = json.Marshal(reply)

	folders, err := sm.GetFolders()
	if err != nil {
		t.Fatalf("GetFolders as the first call failed: %v", err)
	}
	if len(folders) != 1 || folders[0].FolderUid != f.rootUid {
		t.Fatal("Expected only the root folder from the second response.")
	}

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

// CreateFolder can use the folders from the first GetFolders call without another read.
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

func TestFolderBindResumesBeforeWriteAfterRestart(t *testing.T) {
	for _, tc := range []struct {
		name      string
		completed bool
	}{
		{name: "request did not reach the server"},
		{name: "response was lost", completed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer ResetMockResponseQueue()
			sm, config, _, server := newJustBoundSM(t)
			server.finishError = errors.New("mock connection error")
			server.completeBeforeError = tc.completed

			if folders, err := sm.GetFolders(); err == nil || folders != nil {
				t.Fatal("Expected the bind to fail without returning folders.")
			}
			if server.bindFinished != tc.completed || len(server.getFolders) != 2 {
				t.Fatal("The bind requests did not reach the expected stage.")
			}
			if config.Get(ksm.KEY_APP_KEY) == "" || config.Get(ksm.KEY_CLIENT_KEY) != "" {
				t.Fatal("The SDK did not save the app key and remove the client key.")
			}

			reloaded := ksm.NewMemoryKeyValueStorage(config.ReadStorage())
			sm = ksm.NewSecretsManager(&ksm.ClientOptions{Config: reloaded}, Ctx)
			if err := sm.CompleteTransaction("test-transaction", false); err == nil || server.writeCount != 0 {
				t.Fatal("The SDK must not send a write if it cannot confirm the bind.")
			}
			server.finishError = nil
			if err := sm.CompleteTransaction("test-transaction", false); err != nil {
				t.Fatal(err)
			}
			if !server.bindFinished || server.writeCount != 1 || len(server.getFolders) != 4 {
				t.Fatal("The SDK must confirm the bind before it sends the write.")
			}
			for _, request := range server.getFolders[1:] {
				if _, found := request["publicKey"]; found {
					t.Error("A request to finish the bind must not carry the public key.")
				}
			}
			if err := sm.CompleteTransaction("test-transaction", false); err != nil || len(server.getFolders) != 4 {
				t.Fatal("A completed bind must not add a request before the next write.")
			}
		})
	}
}

func populatedBindCache(t *testing.T) *memCache {
	t.Helper()
	key, err := ksm.GetRandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	cached, err := ksm.EncryptAesGcm([]byte(`{}`), key)
	if err != nil {
		t.Fatal(err)
	}
	return &memCache{data: append(key, cached...)}
}

func TestRecordBindDoesNotUseTheOfflineCache(t *testing.T) {
	defer ResetMockResponseQueue()
	sm, config, _, server := newJustBoundSM(t)
	cache := populatedBindCache(t)
	originalCache := bytes.Clone(cache.data)
	sm.SetCache(cache)
	server.finishError = errors.New("mock connection error")

	if records, err := sm.GetSecrets(nil); err == nil || records != nil {
		t.Fatal("The offline cache must not confirm a bind.")
	}
	if len(server.getSecrets) != 2 || !bytes.Equal(cache.data, originalCache) {
		t.Fatal("The first reply must not replace the offline cache.")
	}
	sm = ksm.NewSecretsManager(&ksm.ClientOptions{Config: ksm.NewMemoryKeyValueStorage(config.ReadStorage())}, Ctx)
	sm.SetCache(cache)
	server.finishError = nil
	if _, err := sm.GetSecrets(nil); err != nil || !server.bindFinished {
		t.Fatalf("The record read did not resume the bind. Got error %v.", err)
	}
	if len(server.getSecrets) != 3 || bytes.Equal(cache.data, originalCache) {
		t.Fatal("The SDK must send one live request and cache a successful reply.")
	}
	if _, found := server.getSecrets[2]["publicKey"]; found {
		t.Error("The resumed request must not carry the public key.")
	}
}

func TestRecordBindKeepsCacheWhenTheFinalReplyIsInvalid(t *testing.T) {
	for _, tc := range []struct {
		name       string
		reply      string
		ciphertext bool
		wantError  string
	}{
		{name: "invalid encrypted reply", reply: "invalid", ciphertext: true, wantError: "error decrypting"},
		{name: "invalid record list", reply: `{"records":{}}`, wantError: "invalid get_secret response while finishing the bind"},
		{name: "repeated application key", reply: `{"encryptedAppKey":"again"}`, wantError: "the application bind did not complete"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			defer ResetMockResponseQueue()
			sm, config, _, server := newJustBoundSM(t)
			cache := populatedBindCache(t)
			originalCache := bytes.Clone(cache.data)
			sm.SetCache(cache)
			server.finishResponse = []byte(tc.reply)
			server.finishCiphertext = tc.ciphertext

			if records, err := sm.GetSecrets(nil); err == nil || !strings.Contains(err.Error(), tc.wantError) || records != nil {
				t.Fatalf("Expected a bind error and no records. Got error %v.", err)
			}
			if len(server.getSecrets) != 2 || config.Get(ksm.GetConfigKey("goBindPending")) != "true" {
				t.Fatal("The SDK must keep the bind pending after an invalid final reply.")
			}
			if !bytes.Equal(cache.data, originalCache) {
				t.Fatal("An invalid bind reply must not replace the offline cache.")
			}
		})
	}
}

func TestBindWaitsForPendingStateRemoval(t *testing.T) {
	defer ResetMockResponseQueue()
	sm, config, _, server := newJustBoundSM(t)
	pendingKey := ksm.GetConfigKey("goBindPending")
	sm.Config = bindStorageDeleteRefusal{config, pendingKey}
	cache := populatedBindCache(t)
	originalCache := bytes.Clone(cache.data)
	sm.SetCache(cache)

	const wantError = "failed to clear the pending bind state"
	if records, err := sm.GetSecrets(nil); err == nil || err.Error() != wantError || records != nil {
		t.Fatalf("Expected a pending bind removal error and no records. Got error %v.", err)
	}
	if !server.bindFinished || config.Get(pendingKey) != "true" || !bytes.Equal(cache.data, originalCache) {
		t.Fatal("The SDK must keep the pending state and the offline cache if storage refuses the delete.")
	}
	if err := sm.CompleteTransaction("test-transaction", false); err == nil || err.Error() != wantError || server.writeCount != 0 {
		t.Fatalf("Expected a pending bind removal error and no writes. Got error %v.", err)
	}

	sm.Config = config
	if err := sm.CompleteTransaction("test-transaction", false); err != nil {
		t.Fatal(err)
	}
	if len(server.getFolders) != 2 || config.Get(pendingKey) != "" || server.writeCount != 1 {
		t.Fatal("The SDK must clear the pending state before it sends the write.")
	}
}

type bindStorageSaveRefusal struct {
	ksm.IKeyValueStorage
	key ksm.ConfigKey
}

func (s bindStorageSaveRefusal) Set(key ksm.ConfigKey, value interface{}) map[string]interface{} {
	if key != s.key {
		return s.IKeyValueStorage.Set(key, value)
	}
	// File storage can return the update even when it cannot write the file.
	config := s.ReadStorage()
	config[string(key)] = value
	return config
}

func TestGetFoldersKeepsClientKeyWhenPendingStateSaveFails(t *testing.T) {
	defer ResetMockResponseQueue()
	sm, config, _, server := newJustBoundSM(t)
	clientKey := config.Get(ksm.KEY_CLIENT_KEY)
	sm.Config = bindStorageSaveRefusal{config, ksm.GetConfigKey("goBindPending")}

	folders, err := sm.GetFolders()
	if err == nil || err.Error() != "failed to save the pending bind state" || folders != nil {
		t.Fatalf("Expected a pending bind save error and no folders. Got error %v.", err)
	}
	if len(server.getFolders) != 1 || config.Get(ksm.KEY_APP_KEY) != "" || config.Get(ksm.KEY_CLIENT_KEY) != clientKey {
		t.Fatal("The SDK must keep the client key and not start the second request.")
	}
}

func TestGetFoldersKeepsClientKeyWhenAppKeySaveFails(t *testing.T) {
	defer ResetMockResponseQueue()
	sm, config, f, server := newJustBoundSM(t)
	clientKey := config.Get(ksm.KEY_CLIENT_KEY)
	sm.Config = bindStorageSaveRefusal{config, ksm.KEY_APP_KEY}

	folders, err := sm.GetFolders()
	if err == nil || err.Error() != "failed to save the application key" || folders != nil {
		t.Fatalf("Expected an app key save error and no folders. Got error %v.", err)
	}
	if len(server.getFolders) != 1 {
		t.Fatalf("Expected one request. Got %d.", len(server.getFolders))
	}
	if config.Get(ksm.KEY_CLIENT_KEY) != clientKey {
		t.Fatal("The client key changed after the app key save failed.")
	}

	sm = ksm.NewSecretsManager(&ksm.ClientOptions{Config: config}, Ctx)
	if sm == nil || config.Get(ksm.KEY_CLIENT_KEY) != clientKey {
		t.Fatal("The new client did not keep the client key.")
	}
	folders, err = sm.GetFolders()
	if err != nil {
		t.Fatalf("The new client did not complete the bind. Got error %v.", err)
	}
	requireBoundFolders(t, folders, f)
}

type urlSafeAppKeyStorage struct {
	ksm.IKeyValueStorage
}

func (s urlSafeAppKeyStorage) Set(key ksm.ConfigKey, value interface{}) map[string]interface{} {
	if key == ksm.KEY_APP_KEY {
		value = ksm.BytesToUrlSafeStr(ksm.Base64ToBytes(value.(string)))
	}
	return s.IKeyValueStorage.Set(key, value)
}

func TestGetFoldersAcceptsAppKeyWithDifferentBase64Encoding(t *testing.T) {
	defer ResetMockResponseQueue()
	sm, config, f, server := newJustBoundSM(t)
	sm.Config = urlSafeAppKeyStorage{config}

	folders, err := sm.GetFolders()
	if err != nil {
		t.Fatalf("Expected the bind to complete. Got error %v.", err)
	}
	requireBoundFolders(t, folders, f)
	if !server.bindFinished || config.Get(ksm.KEY_APP_KEY) != ksm.BytesToUrlSafeStr(f.appKey) {
		t.Fatal("The server did not finish the bind with the stored app key.")
	}
}

type bindStorageDeleteRefusal struct {
	ksm.IKeyValueStorage
	key ksm.ConfigKey
}

func (s bindStorageDeleteRefusal) Delete(key ksm.ConfigKey) map[string]interface{} {
	if key == s.key {
		config := s.ReadStorage()
		delete(config, string(key))
		return config
	}
	return s.IKeyValueStorage.Delete(key)
}

func TestGetFoldersReturnsAnErrorWhenTheBindDoesNotComplete(t *testing.T) {
	defer ResetMockResponseQueue()
	sm, config, _, server := newJustBoundSM(t)
	sm.Config = bindStorageDeleteRefusal{config, ksm.KEY_CLIENT_KEY}
	server.repeatAppKey = true

	folders, err := sm.GetFolders()
	if err == nil || err.Error() != "the application bind did not complete" || folders != nil {
		t.Fatalf("Expected an incomplete bind error and no folders. Got error %v.", err)
	}
	if len(server.getFolders) != 2 {
		t.Fatalf("Expected two requests. Got %d.", len(server.getFolders))
	}
	if _, found := server.getFolders[1]["publicKey"]; found {
		t.Fatal("The second request must not carry the public key.")
	}
}

func TestGetFoldersRejectsInvalidFirstBindResponse(t *testing.T) {
	defer ResetMockResponseQueue()
	sm, config, f, server := newJustBoundSM(t)
	clientKey := config.Get(ksm.KEY_CLIENT_KEY)
	f.response = []byte(`{"folders":{}}`)

	folders, err := sm.GetFolders()
	if err == nil || err.Error() != "invalid get_folders response" || folders != nil {
		t.Fatalf("Expected a response error and no folder list. Got %d folders and error %v.", len(folders), err)
	}
	if len(server.getFolders) != 1 {
		t.Fatalf("Expected one request. Got %d.", len(server.getFolders))
	}
	if config.Get(ksm.KEY_APP_KEY) != "" || config.Get(ksm.KEY_CLIENT_KEY) != clientKey {
		t.Fatal("The keys changed after the SDK received an invalid first bind response.")
	}
}

func TestGetFoldersValidatesBindAndLaterResponses(t *testing.T) {
	cases := []struct {
		name      string
		response  string
		wantError bool
	}{
		{name: "empty body", wantError: true},
		{name: "invalid JSON", response: `{"folders":`, wantError: true},
		{name: "array", response: `[]`, wantError: true},
		{name: "null", response: `null`, wantError: true},
		{name: "folders is not an array", response: `{"folders":{}}`, wantError: true},
		{name: "empty list", response: `{"folders":[]}`},
		{name: "omitted folders", response: `{}`},
		{name: "null folders", response: `{"folders":null}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			defer ResetMockResponseQueue()
			sm, _, f, server := newJustBoundSM(t)
			server.finishResponse = []byte(tc.response)

			checkResponse := func(wantError string) {
				t.Helper()
				folders, err := sm.GetFolders()
				if tc.wantError {
					if err == nil || err.Error() != wantError || folders != nil {
						t.Fatalf("Expected %q and no folder list. Got %d folders and error %v.", wantError, len(folders), err)
					}
				} else if err != nil || folders == nil || len(folders) != 0 {
					t.Fatalf("Expected an empty folder list and no error. Got %d folders and error %v.", len(folders), err)
				}
			}

			checkResponse("invalid get_folders response while finishing the bind")
			if len(server.getFolders) != 2 {
				t.Fatalf("Expected two requests. Got %d.", len(server.getFolders))
			}

			if tc.wantError {
				folders, err := sm.GetFolders()
				if err != nil {
					t.Fatalf("The retry did not complete the bind. Got error %v.", err)
				}
				requireBoundFolders(t, folders, f)
			}
			f.response = server.finishResponse
			checkResponse("invalid get_folders response")
			wantRequests := 3
			if tc.wantError {
				wantRequests++
			}
			if len(server.getFolders) != wantRequests {
				t.Fatalf("Expected %d requests. Got %d requests in total.", wantRequests, len(server.getFolders))
			}
		})
	}
}
