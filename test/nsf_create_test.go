package test

// CreateSecret* into an NSF (Keeper Drive) folder writes the Drive body: the record key is wrapped
// with the key of the target folder, the record data is padded to 384 bytes before encryption, and
// the body has no folderKey and needs no owner public key.

import (
	"bytes"
	"encoding/json"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

func newCreateData() *ksm.RecordCreate {
	return ksm.NewRecordCreate("login", "drive record")
}

func createOptionsFor(folderUid, subFolderUid string) *ksm.CreateOptions {
	return &ksm.CreateOptions{FolderUid: folderUid, SubFolderUid: subFolderUid}
}

// requireDriveBody checks the Drive body of a create_secret payload against the target folder key.
func requireDriveBody(t *testing.T, payload map[string]interface{}, folderKey []byte) {
	t.Helper()
	if _, present := payload["folderKey"]; present {
		t.Error("a Drive body must not have folderKey")
	}
	wrapped := ksm.Base64ToBytes(payload["recordKey"].(string))
	if len(wrapped) != 60 {
		t.Fatalf("recordKey: want 60 bytes (AES-GCM wrap), got %d", len(wrapped))
	}
	recordKey, err := ksm.Decrypt(wrapped, folderKey)
	if err != nil || len(recordKey) != 32 {
		t.Fatalf("recordKey must unwrap with the target folder key to 32 bytes, got %d (err %v)", len(recordKey), err)
	}
	data := ksm.Base64ToBytes(payload["data"].(string))
	if len(data) != 412 {
		t.Errorf("data: want 412 encrypted bytes (384 padded), got %d", len(data))
	}
	plain, err := ksm.Decrypt(data, recordKey)
	if err != nil {
		t.Fatalf("data must decrypt with the record key: %v", err)
	}
	var record map[string]interface{}
	if err := json.Unmarshal(plain, &record); err != nil || record["title"] != "drive record" {
		t.Errorf("data must be the record JSON with trailing spaces only, got err %v title %v", err, record["title"])
	}
	if !bytes.HasSuffix(plain, []byte(" ")) {
		t.Error("data must be padded with spaces")
	}
	if payload["recordUid"] == "" {
		t.Error("recordUid is missing")
	}
}

func TestCreateInNsfFolderWritesDriveBody(t *testing.T) {
	nsfUid, _ := GetRandomUid()
	nsfKey, _ := ksm.GetRandomBytes(32)
	sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} { return nil })
	folders := []*ksm.KeeperFolder{{FolderUid: nsfUid, FolderKey: nsfKey, UseGcm: true, IsDrive: true}}
	if _, err := sm.CreateSecretWithRecordDataAndOptions(createOptionsFor(nsfUid, ""), newCreateData(), folders); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if len(server.creates) != 1 {
		t.Fatalf("want 1 create_secret request, got %d", len(server.creates))
	}
	requireDriveBody(t, server.creates[0], nsfKey)
	if server.creates[0]["folderUid"] != nsfUid {
		t.Error("folderUid must be the NSF folder")
	}
}

// The subfolder is the target when it is set, so its key wraps the record key.
func TestCreateInNsfSubfolderUsesSubfolderKey(t *testing.T) {
	sharedUid, _ := GetRandomUid()
	sharedKey, _ := ksm.GetRandomBytes(32)
	nsfUid, _ := GetRandomUid()
	nsfKey, _ := ksm.GetRandomBytes(32)
	sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} { return nil })
	folders := []*ksm.KeeperFolder{
		{FolderUid: sharedUid, FolderKey: sharedKey},
		{FolderUid: nsfUid, FolderKey: nsfKey, UseGcm: true, IsDrive: true},
	}
	if _, err := sm.CreateSecretWithRecordDataAndOptions(createOptionsFor(sharedUid, nsfUid), newCreateData(), folders); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	requireDriveBody(t, server.creates[0], nsfKey)
	if server.creates[0]["subFolderUid"] != nsfUid {
		t.Error("subFolderUid must be the NSF folder")
	}
	if len(server.getSecrets) != 0 {
		t.Errorf("Expected no lookup for a known NSF target. Got %d.", len(server.getSecrets))
	}
}

// A classic target keeps the classic body, so the Drive rule does not leak into classic folders.
func TestCreateInClassicFolderKeepsClassicBody(t *testing.T) {
	uid, _ := GetRandomUid()
	key, _ := ksm.GetRandomBytes(32)
	sm, server, _ := newDriveSM(t, func(*foldersFixture) []interface{} {
		return []interface{}{map[string]interface{}{"folderUid": uid}}
	})
	folders := []*ksm.KeeperFolder{{FolderUid: uid, FolderKey: key}}
	if _, err := sm.CreateSecretWithRecordDataAndOptions(createOptionsFor(uid, ""), newCreateData(), folders); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if len(server.getSecrets) != 1 || len(server.creates) != 1 {
		t.Fatalf("Expected one folder lookup and one create request. Got %d and %d.", len(server.getSecrets), len(server.creates))
	}
	wrapped, _ := server.creates[0]["folderKey"].(string)
	if recordKey, err := ksm.Decrypt(ksm.Base64ToBytes(wrapped), key); err != nil || len(recordKey) != 32 {
		t.Fatal("The classic request must use the supplied shared folder key.")
	}
}

// A subfolder or a folder with an AES-CBC name is settled by get_folders alone: no get_secret
// request, and the classic body.
func TestCreateLookupSettledFolderSendsNoGetSecret(t *testing.T) {
	sm, server, f := newDriveSM(t, func(f *foldersFixture) []interface{} { return nil })
	for _, subfolder := range []string{"", f.gcmUid} {
		if _, err := sm.CreateSecretWithRecordDataAndOptions(createOptionsFor(f.rootUid, subfolder), newCreateData(), nil); err != nil {
			t.Fatalf("create failed: %v", err)
		}
	}
	if len(server.getSecrets) != 0 {
		t.Errorf("want no get_secret request, got %d", len(server.getSecrets))
	}
	if len(server.creates) != 2 {
		t.Fatalf("Expected two create requests. Got %d.", len(server.creates))
	}
	for _, payload := range server.creates {
		if folderKey, _ := payload["folderKey"].(string); folderKey == "" {
			t.Error("a classic body must have folderKey")
		}
	}
}

// topLevelGcmFolder makes get_folders list one top-level folder with an AES-GCM name, a folder
// that get_folders cannot tell from an NSF folder.
func topLevelGcmFolder(t *testing.T, f *foldersFixture, uid string, key []byte) map[string]interface{} {
	t.Helper()
	wrapped, err := ksm.EncryptAesGcm(key, f.appKey)
	if err != nil {
		t.Fatal(err)
	}
	data, err := ksm.EncryptAesGcm([]byte(`{"name":"top"}`), key)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]interface{}{
		"folderUid": uid,
		"folderKey": ksm.BytesToUrlSafeStr(wrapped),
		"data":      ksm.BytesToUrlSafeStr(data),
	}
}

func setFoldersResponse(t *testing.T, f *foldersFixture, entries ...interface{}) {
	t.Helper()
	resp, err := json.Marshal(map[string]interface{}{"folders": entries})
	if err != nil {
		t.Fatal(err)
	}
	f.response = resp
}

// get_secret lists each classic shared folder, also an empty one, but no NSF folder without a
// record. A top-level AES-GCM folder that get_secret does not list is therefore an empty NSF folder.
func TestCreateLookupUnlistedTopLevelGcmFolderIsNsf(t *testing.T) {
	uid, _ := GetRandomUid()
	key, _ := ksm.GetRandomBytes(32)
	sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} {
		setFoldersResponse(t, f, topLevelGcmFolder(t, f, uid, key))
		return nil
	})
	if _, err := sm.CreateSecretWithRecordDataAndOptions(createOptionsFor(uid, ""), newCreateData(), nil); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if len(server.getSecrets) != 1 {
		t.Fatalf("want 1 get_secret request, got %d", len(server.getSecrets))
	}
	if filter, _ := server.getSecrets[0]["requestedFolders"].([]interface{}); len(filter) != 1 || filter[0] != uid {
		t.Errorf("the get_secret request must filter to the target folder, got %v", server.getSecrets[0]["requestedFolders"])
	}
	requireDriveBody(t, server.creates[0], key)
}

// An NSF folder that get_secret lists with data is NSF.
func TestCreateLookupListedNsfFolderIsNsf(t *testing.T) {
	uid, _ := GetRandomUid()
	key, _ := ksm.GetRandomBytes(32)
	sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} {
		setFoldersResponse(t, f, topLevelGcmFolder(t, f, uid, key))
		return []interface{}{topLevelGcmFolder(t, f, uid, key)}
	})
	if _, err := sm.CreateSecretWithRecordDataAndOptions(createOptionsFor(uid, ""), newCreateData(), nil); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	requireDriveBody(t, server.creates[0], key)
}

// A top-level AES-GCM folder that get_secret lists without data is a classic shared folder, so it
// keeps the classic body even though get_folders cannot tell it from an NSF folder.
func TestCreateLookupListedClassicFolderIsClassic(t *testing.T) {
	uid, _ := GetRandomUid()
	key, _ := ksm.GetRandomBytes(32)
	sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} {
		setFoldersResponse(t, f, topLevelGcmFolder(t, f, uid, key))
		listed := topLevelGcmFolder(t, f, uid, key)
		delete(listed, "data")
		return []interface{}{listed}
	})
	if _, err := sm.CreateSecretWithRecordDataAndOptions(createOptionsFor(uid, ""), newCreateData(), nil); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	if folderKey, _ := server.creates[0]["folderKey"].(string); folderKey == "" {
		t.Error("a classic body must have folderKey")
	}
}

// A template record read from an NSF folder is written back with the Drive body.
func TestCreateSecretFromNsfTemplateWritesDriveBody(t *testing.T) {
	name := "drive folder"
	var nsfKey []byte
	nsfUid, _ := GetRandomUid()
	recordUid, _ := GetRandomUid()
	sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} {
		entry := driveEntry(t, f, nsfUid, &name)
		nsfKey, _ = ksm.Decrypt(ksm.UrlSafeStrToBytes(entry["folderKey"].(string)), f.appKey)
		recordKey, _ := ksm.GetRandomBytes(32)
		wrappedRecordKey, err := ksm.EncryptAesGcm(recordKey, nsfKey)
		if err != nil {
			t.Fatal(err)
		}
		data, err := ksm.EncryptAesGcm([]byte(`{"title":"drive record","type":"login","fields":[]}`), recordKey)
		if err != nil {
			t.Fatal(err)
		}
		entry["records"] = []interface{}{map[string]interface{}{
			"recordUid": recordUid,
			"recordKey": ksm.BytesToBase64(wrappedRecordKey),
			"data":      ksm.BytesToBase64(data),
		}}
		return []interface{}{entry}
	})
	records, err := sm.GetSecrets(nil)
	if err != nil || len(records) != 1 {
		t.Fatalf("want 1 record, got %d (err %v)", len(records), err)
	}
	if _, err := sm.CreateSecret(records[0]); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	requireDriveBody(t, server.creates[0], nsfKey)
}

// CreateSecretWithRecordData can use an NSF folder that only get_secret lists.
func TestCreateSecretWithRecordDataInNsfFolderWritesDriveBody(t *testing.T) {
	name := "drive folder"
	var nsfKey []byte
	nsfUid, _ := GetRandomUid()
	sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} {
		entry := driveEntry(t, f, nsfUid, &name)
		wrapped := ksm.UrlSafeStrToBytes(entry["folderKey"].(string))
		nsfKey, _ = ksm.Decrypt(wrapped, f.appKey)
		return []interface{}{entry}
	})
	if _, err := sm.CreateSecretWithRecordData("", nsfUid, newCreateData()); err != nil {
		t.Fatalf("create failed: %v", err)
	}
	requireDriveBody(t, server.creates[0], nsfKey)
}
