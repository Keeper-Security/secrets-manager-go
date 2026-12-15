package test

import "testing"

// A folder entry with data in a get_secret response is an NSF (Keeper Drive) folder. A classic
// shared folder entry has no data. The marker comes from the entry, so the data here is opaque
// bytes that nothing can decrypt.
func TestGetSecretsMarksRecordsOfNsfFolderOnly(t *testing.T) {
	defer ResetMockResponseQueue()
	sm := newThrottleSM()

	res := NewMockResponse([]byte{}, 200, nil)

	nsf := res.AddFolder("", nil)
	nsf.Data = []byte("opaque nsf folder data")
	nsfRecord := nsf.AddRecord("nsf record", "login", "", nil)

	classic := res.AddFolder("", nil)
	classicRecord := classic.AddRecord("classic record", "login", "", nil)

	directRecord := res.AddRecord("direct record", "login", "", nil, nil)

	MockResponseQueue.AddMockResponse(res)

	records, err := sm.GetSecrets(nil)
	if err != nil {
		t.Fatalf("GetSecrets failed: %v", err)
	}
	isDrive := map[string]bool{}
	for _, r := range records {
		isDrive[r.Uid] = r.IsDrive
	}
	if len(isDrive) != 3 {
		t.Fatalf("want 3 records, got %d", len(isDrive))
	}
	if !isDrive[nsfRecord.Uid] {
		t.Error("a record in an NSF folder must have IsDrive true")
	}
	if isDrive[classicRecord.Uid] {
		t.Error("a record in a classic shared folder must have IsDrive false")
	}
	if isDrive[directRecord.Uid] {
		t.Error("a record shared directly to the application must have IsDrive false")
	}
}
