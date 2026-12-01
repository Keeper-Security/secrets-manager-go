package test

// KSM-1064: a subfolder key is read by its length (60 bytes AES-GCM, 64 bytes AES-CBC), and a
// rename encrypts the folder data in the cipher the folder already uses.

import (
	"encoding/json"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

func findFolder(folders []*ksm.KeeperFolder, uid string) *ksm.KeeperFolder {
	for _, f := range folders {
		if f.FolderUid == uid {
			return f
		}
	}
	return nil
}

// KSM-1064 AC2: one response with a 60-byte and a 64-byte subfolder key. Both names decrypt, both
// keys unwrap, and UseGcm is true only for the 60-byte folder.
func TestGetFoldersReadsSubfoldersByKeySize(t *testing.T) {
	defer ResetMockResponseQueue()
	f := newFoldersFixture(t)
	sm, _ := newFolderServerSM(f)

	folders, err := sm.GetFolders()
	if err != nil {
		t.Fatalf("GetFolders failed: %v", err)
	}

	for _, c := range []struct {
		uid, name string
		key       []byte
		useGcm    bool
	}{
		{f.gcmUid, "gcm sub", f.gcmKey, true},
		{f.cbcUid, "cbc sub", f.cbcKey, false},
	} {
		folder := findFolder(folders, c.uid)
		if folder == nil {
			t.Fatalf("folder %s was not returned", c.uid)
		}
		if folder.Name != c.name {
			t.Errorf("folder %s: want name %q, got %q", c.uid, c.name, folder.Name)
		}
		if string(folder.FolderKey) != string(c.key) {
			t.Errorf("folder %s: folder key does not match", c.uid)
		}
		if folder.UseGcm != c.useGcm {
			t.Errorf("folder %s: want UseGcm %v, got %v", c.uid, c.useGcm, folder.UseGcm)
		}
	}
}

// KSM-1064 AC3: renaming each subfolder sends data in that folder's own cipher. The GCM folder's
// data decrypts with AES-GCM, and the CBC folder's data is whole AES-CBC blocks that decrypt with
// AES-CBC (DecryptAesCbc panics on anything else, so the length is checked first).
func TestUpdateFolderKeepsEachFolderCipher(t *testing.T) {
	defer ResetMockResponseQueue()
	f := newFoldersFixture(t)
	sm, server := newFolderServerSM(f)

	folders, err := sm.GetFolders()
	if err != nil {
		t.Fatalf("GetFolders failed: %v", err)
	}
	if err := sm.UpdateFolder(f.gcmUid, "renamed gcm", folders); err != nil {
		t.Fatalf("UpdateFolder (GCM folder) failed: %v", err)
	}
	if err := sm.UpdateFolder(f.cbcUid, "renamed cbc", folders); err != nil {
		t.Fatalf("UpdateFolder (CBC folder) failed: %v", err)
	}
	if len(server.updates) != 2 {
		t.Fatalf("want 2 update_folder requests, got %d", len(server.updates))
	}

	nameOf := func(plain []byte) string {
		var meta struct {
			Name string `json:"name"`
		}
		if err := json.Unmarshal(plain, &meta); err != nil {
			t.Fatalf("folder data is not JSON: %v", err)
		}
		return meta.Name
	}

	gcmData := ksm.UrlSafeStrToBytes(server.updates[0]["data"].(string))
	plain, err := ksm.Decrypt(gcmData, f.gcmKey)
	if err != nil {
		t.Fatalf("GCM folder: data must decrypt with AES-GCM: %v", err)
	}
	if got := nameOf(plain); got != "renamed gcm" {
		t.Errorf("GCM folder: want name %q, got %q", "renamed gcm", got)
	}

	cbcData := ksm.UrlSafeStrToBytes(server.updates[1]["data"].(string))
	if len(cbcData) <= 16 || len(cbcData)%16 != 0 {
		t.Fatalf("CBC folder: data is %d bytes, not an AES-CBC value", len(cbcData))
	}
	plain, err = ksm.DecryptAesCbc(cbcData, f.cbcKey)
	if err != nil {
		t.Fatalf("CBC folder: data must decrypt with AES-CBC: %v", err)
	}
	if got := nameOf(plain); got != "renamed cbc" {
		t.Errorf("CBC folder: want name %q, got %q", "renamed cbc", got)
	}
}
