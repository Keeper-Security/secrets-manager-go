package test

// KSM-1146: GetFolders must not write a key or folder data to the log when that text is not valid
// base64, and must not hang when the parent links of two folders form a cycle.

import (
	"strings"
	"testing"
	"time"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

func requireNotLogged(t *testing.T, log string, secrets ...string) {
	t.Helper()
	for _, secret := range secrets {
		if secret != "" && strings.Contains(log, secret) {
			t.Errorf("log holds secret text of %d characters", len(secret))
		}
	}
}

// The "!" makes the text invalid base64. Without the fix the decoder logs the whole text.
func TestGetFoldersDoesNotLogUndecodableFolderText(t *testing.T) {
	cases := []struct {
		name  string
		entry int
		field string
	}{
		{"data of a classic subfolder", cbcEntry, "data"},
		{"data of a GCM subfolder", gcmEntry, "data"},
		{"key of a subfolder", cbcEntry, "folderKey"},
		{"key of the shared folder", rootEntry, "folderKey"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			defer ResetMockResponseQueue()
			log := captureLog(t)
			f := newFoldersFixture(t)
			var valid string
			damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
				entry := entries[c.entry].(map[string]interface{})
				valid = entry[c.field].(string)
				entry[c.field] = valid + "!"
			})
			sm, _ := newFolderServerSM(f)

			if _, err := sm.GetFolders(); err != nil {
				t.Fatalf("GetFolders failed: %v", err)
			}
			requireNotLogged(t, log.String(), valid)
		})
	}
}

func TestGetFoldersDoesNotLogUndecodableAppKey(t *testing.T) {
	defer ResetMockResponseQueue()
	log := captureLog(t)
	f := newFoldersFixture(t)
	configJson := MockConfig{}.MakeJson(MockConfig{}.MakeConfig(nil, "", ksm.BytesToBase64(f.appKey)+"!", ""))
	sm := ksm.NewSecretsManager(&ksm.ClientOptions{Config: ksm.NewMemoryKeyValueStorage(configJson)}, Ctx)
	(*Ctx).Transport = &folderServer{fixture: f}

	if _, err := sm.GetFolders(); err == nil {
		t.Fatal("want an error for an app key that is not base64, got nil")
	}
	requireNotLogged(t, log.String(), ksm.BytesToUrlSafeStr(f.appKey), ksm.BytesToBase64(f.appKey))
}

// The public decoders take keys and tokens from the config and the one-time token. A value that
// is not valid base64 must not reach the log, whichever caller passes it.
func TestBase64DecodersDoNotLogTheirInput(t *testing.T) {
	secret := "H_7XwQdyX8UM_ltRRZIrzB_draRNZ7pKGxINAm2okpk"
	cases := []struct {
		name   string
		decode func(string) []byte
	}{
		{"UrlSafeStrToBytes", ksm.UrlSafeStrToBytes},
		{"Base64ToBytes", ksm.Base64ToBytes},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			log := captureLog(t)
			if got := c.decode(secret + "!"); got != nil {
				t.Fatalf("want nil for text that is not base64, got %d bytes", len(got))
			}
			requireNotLogged(t, log.String(), secret)
		})
	}
}

// Two subfolders that name each other as parent have no path to a shared folder. They are skipped
// and the call returns. Without the fix the key lookup never returns.
func TestGetFoldersSkipsFoldersWhoseParentsFormACycle(t *testing.T) {
	defer ResetMockResponseQueue()
	f := newFoldersFixture(t)
	damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
		entries[gcmEntry].(map[string]interface{})["parent"] = f.cbcUid
		entries[cbcEntry].(map[string]interface{})["parent"] = f.gcmUid
	})
	sm, _ := newFolderServerSM(f)

	type result struct {
		folders []*ksm.KeeperFolder
		err     error
	}
	done := make(chan result, 1)
	go func() {
		folders, err := sm.GetFolders()
		done <- result{folders, err}
	}()
	select {
	case r := <-done:
		if r.err != nil {
			t.Fatalf("GetFolders failed: %v", r.err)
		}
		requireFolders(t, r.folders, f.rootUid)
	case <-time.After(5 * time.Second):
		t.Fatal("GetFolders did not return: the parent links form a cycle")
	}
}

// KSM-1296 AC3: the log tells a cycle from a missing parent and names the UID where the cycle
// closes. The walk can start at either folder, so either UID is a correct answer.
func TestGetFoldersLogNamesTheFolderWhereAParentCycleCloses(t *testing.T) {
	defer ResetMockResponseQueue()
	log := captureLog(t)
	f := newFoldersFixture(t)
	damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
		entries[gcmEntry].(map[string]interface{})["parent"] = f.cbcUid
		entries[cbcEntry].(map[string]interface{})["parent"] = f.gcmUid
	})
	sm, _ := newFolderServerSM(f)

	if _, err := sm.GetFolders(); err != nil {
		t.Fatalf("GetFolders failed: %v", err)
	}
	text := log.String()
	if !strings.Contains(strings.ToLower(text), "cycle") {
		t.Errorf("log does not say the parent links form a cycle: %q", text)
	}
	if !strings.Contains(text, f.cbcUid) && !strings.Contains(text, f.gcmUid) {
		t.Errorf("log does not name a folder in the cycle: %q", text)
	}
}

func TestGetFoldersLogDoesNotCallAMissingParentACycle(t *testing.T) {
	defer ResetMockResponseQueue()
	log := captureLog(t)
	f := newFoldersFixture(t)
	damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
		entries[gcmEntry].(map[string]interface{})["parent"] = "UnknownParentUid0000000"
	})
	sm, _ := newFolderServerSM(f)

	if _, err := sm.GetFolders(); err != nil {
		t.Fatalf("GetFolders failed: %v", err)
	}
	if strings.Contains(strings.ToLower(log.String()), "cycle") {
		t.Errorf("log calls a missing parent a cycle: %q", log.String())
	}
}
