package test

// KSM-1146: GetFolders skips a folder it cannot parse or decrypt, logs only the folder UID, and
// returns every other folder. Each test serves the folder fixture with one entry damaged.

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
	klog "github.com/keeper-security/secrets-manager-go/core/logger"
)

// Indexes of the fixture's folder entries.
const (
	rootEntry = 0
	gcmEntry  = 1
	cbcEntry  = 2
)

// damageResponse rewrites the fixture's get_folders response before it is served.
func damageResponse(t *testing.T, f *foldersFixture, edit func(resp map[string]interface{}, entries []interface{})) {
	t.Helper()
	var resp map[string]interface{}
	if err := json.Unmarshal(f.response, &resp); err != nil {
		t.Fatal(err)
	}
	edit(resp, resp["folders"].([]interface{}))
	out, err := json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	f.response = out
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	klog.SetOutput(buf)
	t.Cleanup(func() { klog.SetOutput(os.Stdout) })
	return buf
}

// requireFolders checks that GetFolders returned exactly the wanted folder UIDs.
func requireFolders(t *testing.T, folders []*ksm.KeeperFolder, want ...string) {
	t.Helper()
	if len(folders) != len(want) {
		t.Fatalf("want %d folders, got %d", len(want), len(folders))
	}
	for _, uid := range want {
		if findFolder(folders, uid) == nil {
			t.Errorf("folder %s was not returned", uid)
		}
	}
}

// requireSkipLog checks that the log names the skipped folder and holds none of the secret
// strings: folder names, folder keys, and the damaged data.
func requireSkipLog(t *testing.T, log string, skippedUid string, f *foldersFixture, extra ...string) {
	t.Helper()
	if !strings.Contains(log, skippedUid) {
		t.Errorf("log does not name the skipped folder %s", skippedUid)
	}
	forbidden := append([]string{"root", "gcm sub", "cbc sub"}, extra...)
	for _, key := range [][]byte{f.appKey, f.rootKey, f.gcmKey, f.cbcKey} {
		forbidden = append(forbidden, ksm.BytesToUrlSafeStr(key), ksm.BytesToBase64(key))
	}
	for _, secret := range forbidden {
		if strings.Contains(log, secret) {
			t.Errorf("log holds secret text %q", secret)
		}
	}
}

// KSM-1146 AC1: a folder entry that is not an object is skipped and the call does not crash.
func TestGetFoldersSkipsEntryThatIsNotAnObject(t *testing.T) {
	defer ResetMockResponseQueue()
	f := newFoldersFixture(t)
	damageResponse(t, f, func(resp map[string]interface{}, entries []interface{}) {
		resp["folders"] = append(entries, "not-an-object", 42, nil)
	})
	sm, _ := newFolderServerSM(f)

	folders, err := sm.GetFolders()
	if err != nil {
		t.Fatalf("GetFolders failed: %v", err)
	}
	requireFolders(t, folders, f.rootUid, f.gcmUid, f.cbcUid)
}

// KSM-1146 AC2: a folder with a missing or non-text folder key is skipped.
func TestGetFoldersSkipsFolderWithMissingOrNonTextKey(t *testing.T) {
	cases := map[string]func(entry map[string]interface{}){
		"missing":  func(e map[string]interface{}) { delete(e, "folderKey") },
		"non-text": func(e map[string]interface{}) { e["folderKey"] = 12345 },
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			defer ResetMockResponseQueue()
			log := captureLog(t)
			f := newFoldersFixture(t)
			damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
				damage(entries[cbcEntry].(map[string]interface{}))
				damage(entries[gcmEntry].(map[string]interface{}))
			})
			sm, _ := newFolderServerSM(f)

			folders, err := sm.GetFolders()
			if err != nil {
				t.Fatalf("GetFolders failed: %v", err)
			}
			requireFolders(t, folders, f.rootUid)
			requireSkipLog(t, log.String(), f.cbcUid, f)
			requireSkipLog(t, log.String(), f.gcmUid, f)
		})
	}
}

// KSM-1146 AC3: a folder whose key fails to decrypt is skipped. The first case has no data field,
// the only way an undecryptable key used to return a folder (with an empty key and name); with
// data present the name decryption fails and skips the folder already. The second case is a key
// that is not a whole number of AES blocks, which makes DecryptAesCbc panic.
func TestGetFoldersSkipsFolderWhoseKeyFailsToDecrypt(t *testing.T) {
	cases := []struct {
		name     string
		size     int
		dropData bool
	}{
		{"60 bytes fail AES-GCM authentication and the folder has no data", 60, true},
		{"61 bytes are not a whole number of AES blocks", 61, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			defer ResetMockResponseQueue()
			log := captureLog(t)
			f := newFoldersFixture(t)
			junk, _ := ksm.GetRandomBytes(c.size)
			damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
				entry := entries[cbcEntry].(map[string]interface{})
				entry["folderKey"] = ksm.BytesToUrlSafeStr(junk)
				if c.dropData {
					delete(entry, "data")
				}
			})
			sm, _ := newFolderServerSM(f)

			folders, err := sm.GetFolders()
			if err != nil {
				t.Fatalf("GetFolders failed: %v", err)
			}
			requireFolders(t, folders, f.rootUid, f.gcmUid)
			requireSkipLog(t, log.String(), f.cbcUid, f, ksm.BytesToUrlSafeStr(junk))
		})
	}
}

// KSM-1146 AC3 and AC5: a folder whose data decrypts to something that is not JSON is skipped. The
// log must not echo the decrypted text. A JSON syntax error quotes one byte of its input
// ("invalid character 'S' ..."), so the log is also checked for that wording.
func TestGetFoldersSkipsFolderWhoseDataIsNotJson(t *testing.T) {
	defer ResetMockResponseQueue()
	log := captureLog(t)
	f := newFoldersFixture(t)
	bad, err := ksm.EncryptAesGcm([]byte("SECRET-not-json"), f.gcmKey)
	if err != nil {
		t.Fatal(err)
	}
	damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
		entries[gcmEntry].(map[string]interface{})["data"] = ksm.BytesToUrlSafeStr(bad)
	})
	sm, _ := newFolderServerSM(f)

	folders, err := sm.GetFolders()
	if err != nil {
		t.Fatalf("GetFolders failed: %v", err)
	}
	requireFolders(t, folders, f.rootUid, f.cbcUid)
	requireSkipLog(t, log.String(), f.gcmUid, f, "SECRET", "invalid character", ksm.BytesToUrlSafeStr(bad))
}

// KSM-1146: an encryptedAppKey that is not text returns an error and does not crash. The client
// key is set after the client is built (building it removes the key when an app key exists) so
// the call gets past the client-key check to the type assertion.
func TestGetFoldersRejectsNonTextEncryptedAppKey(t *testing.T) {
	defer ResetMockResponseQueue()
	f := newFoldersFixture(t)
	damageResponse(t, f, func(resp map[string]interface{}, _ []interface{}) {
		resp["encryptedAppKey"] = 12345
	})
	configJson := MockConfig{}.MakeJson(MockConfig{}.MakeConfig(nil, "", ksm.BytesToBase64(f.appKey), ""))
	config := ksm.NewMemoryKeyValueStorage(configJson)
	sm := ksm.NewSecretsManager(&ksm.ClientOptions{Config: config}, Ctx)
	clientKey, _ := ksm.GetRandomBytes(32)
	config.Set(ksm.KEY_CLIENT_KEY, ksm.BytesToUrlSafeStr(clientKey))
	(*Ctx).Transport = &folderServer{fixture: f}

	if _, err := sm.GetFolders(); err == nil {
		t.Fatal("want an error for a non-text encryptedAppKey, got nil")
	}
}
