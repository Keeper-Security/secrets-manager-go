package test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

// Folder data holds more than the name (the web vault stores the color there). Renaming a folder
// must write back every other field unchanged, in the folder's own cipher.
const richFolderData = `{"name":"original","color":"red","flag":false,"zero":0,"nothing":null,` +
	`"big":12345678901234567890,"text":"ü ☃ 日本語","extra":{"nested":{"list":[1,null,false,0,"ü"]}}}`

type renameFixture struct {
	appKey                  []byte
	rootUid, cbcUid, gcmUid string
	cbcKey, gcmKey          []byte
	subfolderData           string
	omitSubfolderData       bool
}

func newRenameFixture(t *testing.T) *renameFixture {
	t.Helper()
	f := &renameFixture{subfolderData: richFolderData}
	f.appKey, _ = ksm.GetRandomBytes(32)
	f.cbcKey, _ = ksm.GetRandomBytes(32)
	f.gcmKey, _ = ksm.GetRandomBytes(32)
	f.rootUid, _ = GetRandomUid()
	f.cbcUid, _ = GetRandomUid()
	f.gcmUid, _ = GetRandomUid()
	return f
}

// response builds an encrypted get_folders reply: a root folder and two classic subfolders, one
// whose key is wrapped with AES-CBC and one with AES-GCM.
func (f *renameFixture) response(t *testing.T) []byte {
	t.Helper()
	must := func(b []byte, err error) string {
		if err != nil {
			t.Fatalf("fixture encryption failed: %v", err)
		}
		return ksm.BytesToUrlSafeStr(b)
	}
	rootKey := bytes.Repeat([]byte{7}, 32)
	sub := func(uid string, key []byte, gcm bool) map[string]interface{} {
		m := map[string]interface{}{"folderUid": uid, "parent": f.rootUid}
		if gcm {
			m["folderKey"] = must(ksm.EncryptAesGcm(key, rootKey))
			m["data"] = must(ksm.EncryptAesGcm([]byte(f.subfolderData), key))
		} else {
			m["folderKey"] = must(ksm.EncryptAesCbc(key, rootKey))
			m["data"] = must(ksm.EncryptAesCbc([]byte(f.subfolderData), key))
		}
		if f.omitSubfolderData {
			delete(m, "data")
		}
		return m
	}
	resp, err := json.Marshal(map[string]interface{}{"folders": []interface{}{
		map[string]interface{}{
			"folderUid": f.rootUid,
			"folderKey": must(ksm.EncryptAesGcm(rootKey, f.appKey)),
			"data":      must(ksm.EncryptAesCbc([]byte(`{"name":"root"}`), rootKey)),
		},
		sub(f.cbcUid, f.cbcKey, false),
		sub(f.gcmUid, f.gcmKey, true),
	}})
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// renameServer serves get_folders and records every update_folder body, decrypted.
type renameServer struct {
	t           *testing.T
	fixture     *renameFixture
	context     **ksm.Context
	folderReads int
	updates     []map[string]interface{}
}

func (s *renameServer) RoundTrip(req *http.Request) (*http.Response, error) {
	key := (*s.context).TransmissionKey.Key
	endpoint := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
	body := []byte{}
	switch endpoint {
	case "get_folders":
		s.folderReads++
		enc, err := ksm.EncryptAesGcm(s.fixture.response(s.t), key)
		if err != nil {
			return nil, err
		}
		body = enc
	case "update_folder":
		raw, _ := io.ReadAll(req.Body)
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

func newRenameClient(t *testing.T, f *renameFixture) (*ksm.SecretsManager, *renameServer) {
	t.Helper()
	configJson := MockConfig{}.MakeJson(MockConfig{}.MakeConfig(nil, "", ksm.BytesToBase64(f.appKey), ""))
	ctx := &ksm.Context{}
	server := &renameServer{t: t, fixture: f, context: &ctx}
	ctx.Transport = server
	sm := ksm.NewSecretsManager(&ksm.ClientOptions{Config: ksm.NewMemoryKeyValueStorage(configJson)}, &ctx)
	return sm, server
}

// decodeData decrypts an update_folder data value with the folder's key and cipher, keeping
// numbers as text so a 64-bit integer does not round through float64.
func decodeData(t *testing.T, payload map[string]interface{}, key []byte, gcm bool) map[string]interface{} {
	t.Helper()
	enc, _ := payload["data"].(string)
	var plain []byte
	var err error
	if gcm {
		plain, err = ksm.Decrypt(ksm.UrlSafeStrToBytes(enc), key)
	} else {
		plain, err = ksm.DecryptAesCbc(ksm.UrlSafeStrToBytes(enc), key)
	}
	if err != nil {
		t.Fatalf("update payload does not decrypt with the folder's own key and cipher (gcm=%v): %v", gcm, err)
	}
	return parseData(t, plain)
}

func parseData(t *testing.T, raw []byte) map[string]interface{} {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var out map[string]interface{}
	if err := dec.Decode(&out); err != nil {
		t.Fatalf("folder data is not JSON: %v", err)
	}
	return out
}

func assertOnlyNameChanged(t *testing.T, got map[string]interface{}, oldData, newName string) {
	t.Helper()
	want := parseData(t, []byte(oldData))
	want["name"] = newName
	if !reflect.DeepEqual(got, want) {
		t.Errorf("folder data after rename differs from the original in more than the name\n got: %v\nwant: %v", got, want)
	}
}

func TestUpdateFolderKeepsAllDataExceptName(t *testing.T) {
	folderLists := map[string]func(sm *ksm.SecretsManager, f *renameFixture) []*ksm.KeeperFolder{
		"no list":    func(*ksm.SecretsManager, *renameFixture) []*ksm.KeeperFolder { return nil },
		"empty list": func(*ksm.SecretsManager, *renameFixture) []*ksm.KeeperFolder { return []*ksm.KeeperFolder{} },
		"list from GetFolders": func(sm *ksm.SecretsManager, f *renameFixture) []*ksm.KeeperFolder {
			folders, err := sm.GetFolders()
			if err != nil {
				t.Fatalf("GetFolders failed: %v", err)
			}
			return folders
		},
	}
	for listName, makeList := range folderLists {
		for _, cipher := range []string{"CBC", "GCM"} {
			t.Run(listName+"/"+cipher, func(t *testing.T) {
				f := newRenameFixture(t)
				sm, server := newRenameClient(t, f)
				uid, key, gcm := f.cbcUid, f.cbcKey, false
				if cipher == "GCM" {
					uid, key, gcm = f.gcmUid, f.gcmKey, true
				}

				folders := makeList(sm, f)
				reads := server.folderReads
				if err := sm.UpdateFolder(uid, "renamed", folders); err != nil {
					t.Fatalf("UpdateFolder failed: %v", err)
				}

				if got := server.folderReads - reads; got != 1 {
					t.Errorf("expected 1 get_folders request during the rename, got %d", got)
				}
				if len(server.updates) != 1 {
					t.Fatalf("expected 1 update_folder request, got %d", len(server.updates))
				}
				assertOnlyNameChanged(t, decodeData(t, server.updates[0], key, gcm), f.subfolderData, "renamed")
			})
		}
	}
}

func TestUpdateFolderKeepsCurrentDataWithCachedFolders(t *testing.T) {
	f := newRenameFixture(t)
	sm, server := newRenameClient(t, f)
	cached, err := sm.GetFolders()
	if err != nil {
		t.Fatalf("GetFolders failed: %v", err)
	}

	f.subfolderData = strings.Replace(f.subfolderData, `"color":"red"`, `"color":"blue"`, 1)
	if err := sm.UpdateFolder(f.gcmUid, "renamed", cached); err != nil {
		t.Fatalf("UpdateFolder failed: %v", err)
	}

	if len(server.updates) != 1 {
		t.Fatalf("expected 1 update_folder request, got %d", len(server.updates))
	}
	assertOnlyNameChanged(t, decodeData(t, server.updates[0], f.gcmKey, true), f.subfolderData, "renamed")
}

func TestUpdateFolderRefreshesFolderWithoutData(t *testing.T) {
	f := newRenameFixture(t)
	sm, server := newRenameClient(t, f)

	// A caller-built folder has no decrypted data. Its key and cipher flag are also stale: the
	// refreshed folder must supply the data, the key and the cipher.
	staleKey, _ := ksm.GetRandomBytes(32)
	supplied := []*ksm.KeeperFolder{{FolderUid: f.gcmUid, FolderKey: staleKey, UseGcm: false}}

	if err := sm.UpdateFolder(f.gcmUid, "renamed", supplied); err != nil {
		t.Fatalf("UpdateFolder failed: %v", err)
	}

	if server.folderReads != 1 {
		t.Errorf("expected 1 get_folders read to refresh the folder, got %d", server.folderReads)
	}
	if len(server.updates) != 1 {
		t.Fatalf("expected 1 update_folder request, got %d", len(server.updates))
	}
	assertOnlyNameChanged(t, decodeData(t, server.updates[0], f.gcmKey, true), f.subfolderData, "renamed")
}

func TestUpdateFolderRejectsTargetNotInSuppliedList(t *testing.T) {
	f := newRenameFixture(t)
	sm, server := newRenameClient(t, f)
	supplied := []*ksm.KeeperFolder{{FolderUid: f.gcmUid, FolderKey: f.gcmKey}}

	if err := sm.UpdateFolder(f.cbcUid, "renamed", supplied); err == nil {
		t.Fatal("expected an error for a folder outside the supplied list")
	}
	if server.folderReads != 0 || len(server.updates) != 0 {
		t.Errorf("expected no requests, got %d get_folders and %d update_folder", server.folderReads, len(server.updates))
	}
}

func TestUpdateFolderSendsNothingWhenDataStaysUnavailable(t *testing.T) {
	f := newRenameFixture(t)
	f.omitSubfolderData = true
	sm, server := newRenameClient(t, f)

	err := sm.UpdateFolder(f.cbcUid, "renamed", nil)

	if err == nil {
		t.Fatal("expected an error when the folder data is unavailable, got nil")
	}
	if server.folderReads != 1 {
		t.Errorf("expected 1 get_folders request, got %d", server.folderReads)
	}
	if len(server.updates) != 0 {
		t.Errorf("update_folder was sent %d time(s) without the complete folder data", len(server.updates))
	}
}
