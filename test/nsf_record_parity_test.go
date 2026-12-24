package test

import (
	"encoding/json"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

func recordReadFixture(t *testing.T, uid, title string, key []byte, wrapKey bool) map[string]interface{} {
	t.Helper()
	entry := map[string]interface{}{"recordUid": uid}
	recordKey := key
	if wrapKey {
		var err error
		recordKey, err = ksm.GetRandomBytes(32)
		if err != nil {
			t.Fatal(err)
		}
		wrappedKey, err := ksm.EncryptAesGcm(recordKey, key)
		if err != nil {
			t.Fatal(err)
		}
		entry["recordKey"] = ksm.BytesToBase64(wrappedKey)
	}
	data, err := ksm.EncryptAesGcm([]byte(ksm.NewRecordCreate("login", title).ToJson()), recordKey)
	if err != nil {
		t.Fatal(err)
	}
	entry["data"] = ksm.BytesToBase64(data)
	return entry
}

func recordReadFolderKey(t *testing.T, f *foldersFixture, entry map[string]interface{}) []byte {
	t.Helper()
	key, err := ksm.Decrypt(ksm.Base64ToBytes(entry["folderKey"].(string)), f.appKey)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestFlatRecordFolderParity(t *testing.T) {
	sm, server, f := newDriveSM(t, func(*foldersFixture) []interface{} { return nil })
	driveUid, unlistedUid := ksm.GenerateUid(), ksm.GenerateUid()
	name := "Drive"
	drive := driveEntry(t, f, driveUid, &name)
	driveKey := recordReadFolderKey(t, f, drive)
	classic := topLevelGcmFolder(t, f, f.rootUid, f.rootKey)
	delete(classic, "data")
	duplicate := driveEntry(t, f, driveUid, nil)
	delete(duplicate, "data")

	cases := []struct {
		title       string
		folderUid   string
		innerUid    string
		key         []byte
		wrapKey     bool
		wantFolder  string
		wantIsDrive bool
	}{
		{"Flat NSF record", "", driveUid, driveKey, true, driveUid, true},
		{"Flat NSF record with folderUid", driveUid, "", driveKey, true, driveUid, true},
		{"Flat classic record", f.rootUid, unlistedUid, f.rootKey, true, f.rootUid, false},
		{"Direct record with innerFolderUid", "", driveUid, f.appKey, false, "", false},
		{"Direct record with wrapped key", "", unlistedUid, f.appKey, true, "", false},
	}
	entries := make([]map[string]interface{}, 0, len(cases))
	for _, tc := range cases {
		entry := recordReadFixture(t, ksm.GenerateUid(), tc.title, tc.key, tc.wrapKey)
		if tc.folderUid != "" {
			entry["folderUid"] = tc.folderUid
		}
		if tc.innerUid != "" {
			entry["innerFolderUid"] = tc.innerUid
		}
		entries = append(entries, entry)
	}
	body, err := json.Marshal(map[string]interface{}{
		"folders": []interface{}{classic, duplicate, drive, duplicate},
		"records": entries,
	})
	if err != nil {
		t.Fatal(err)
	}
	server.secretResponse = body

	records, err := sm.GetSecrets(nil)
	if err != nil || len(records) != len(cases) {
		t.Fatalf("GetSecrets: got %d records and error %v. Want %d records.", len(records), err, len(cases))
	}
	for i, tc := range cases {
		record := records[i]
		if record.Uid != entries[i]["recordUid"] || record.Title() != tc.title ||
			record.FolderUid() != tc.wantFolder || record.InnerFolderUid() != tc.innerUid || record.IsDrive != tc.wantIsDrive {
			t.Errorf("%s: got UID %q, title %q, folderUid %q, innerFolderUid %q, IsDrive %v.",
				tc.title, record.Uid, record.Title(), record.FolderUid(), record.InnerFolderUid(), record.IsDrive)
		}
	}
}

func TestNsfRecordViewsAndTemplates(t *testing.T) {
	driveUid, templateUid := ksm.GenerateUid(), ksm.GenerateUid()
	var driveKey []byte
	sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} {
		name := "Drive"
		entry := driveEntry(t, f, driveUid, &name)
		driveKey = recordReadFolderKey(t, f, entry)
		entry["records"] = []interface{}{recordReadFixture(t, templateUid, "drive record", driveKey, true)}
		return []interface{}{entry}
	})
	response, err := sm.GetSecretsFullResponse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Records) != 1 || !response.Records[0].IsDrive {
		t.Fatal("GetSecretsFullResponse must return one NSF record.")
	}
	if len(response.Folders) != 1 || !response.Folders[0].IsDrive {
		t.Fatal("GetSecretsFullResponse must return one NSF folder.")
	}
	folder := response.Folders[0]
	folderRecords := folder.Records()
	if len(folderRecords) != 1 {
		t.Fatalf("Folder.Records: got %d records. Want 1.", len(folderRecords))
	}
	if !folderRecords[0].IsDrive {
		t.Error("Folder.Records did not set IsDrive.")
	}

	constructors := []struct {
		name      string
		newRecord func(string) (*ksm.Record, error)
	}{
		{"NewRecord", func(uid string) (*ksm.Record, error) {
			return ksm.NewRecord(templateUid, response.Records, uid)
		}},
		{"NewRecordClone", func(uid string) (*ksm.Record, error) {
			return ksm.NewRecordClone(templateUid, folderRecords, uid)
		}},
		{"NewRecordFromRecordDataWithUid", func(uid string) (*ksm.Record, error) {
			return ksm.NewRecordFromRecordDataWithUid(uid, newCreateData(), folder), nil
		}},
	}
	for _, tc := range constructors {
		t.Run(tc.name, func(t *testing.T) {
			uid := ksm.GenerateUid()
			record, err := tc.newRecord(uid)
			if err != nil || record == nil {
				t.Fatalf("Create record from the template: %v", err)
			}
			if !record.IsDrive {
				t.Error("The new record did not keep IsDrive.")
			}
			record.SetTitle("drive record")
			before := len(server.creates)
			if got, err := sm.CreateSecret(record); err != nil || got != uid {
				t.Fatalf("CreateSecret: got UID %q and error %v. Want UID %q.", got, err, uid)
			}
			if len(server.creates) != before+1 {
				t.Fatal("CreateSecret must send one request.")
			}
			payload := server.creates[before]
			if payload["folderUid"] != driveUid || payload["recordUid"] != uid {
				t.Errorf("CreateSecret sent folderUid %q and recordUid %q.", payload["folderUid"], payload["recordUid"])
			}
			requireDriveBody(t, payload, driveKey)
		})
	}
}
