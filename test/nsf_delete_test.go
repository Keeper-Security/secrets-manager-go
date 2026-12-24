package test

// DeleteFolder sends only subfolders of confirmed classic shared folders.
// It returns a local status for every other UID.

import (
	"fmt"
	"testing"
)

func sharedFolderStatus(uid string) string {
	return fmt.Sprintf("access_denied: Folder [%s] is a shared folder and cannot be deleted", uid)
}

func unknownFolderStatus(uid string) string {
	return fmt.Sprintf("doesnt_exist: Folder [%s] is either not associated with this device, has already been deleted, or doesn't exist", uid)
}

func deletedUids(t *testing.T, server *driveServer) []interface{} {
	t.Helper()
	if len(server.deletes) != 1 {
		t.Fatalf("want 1 delete_folder request, got %d", len(server.deletes))
	}
	uids, _ := server.deletes[0]["folderUids"].([]interface{})
	return uids
}

func TestDeleteFolderSendsSubfoldersOnly(t *testing.T) {
	sm, server, f := newDriveSM(t, func(f *foldersFixture) []interface{} { return nil })
	unknownUid, _ := GetRandomUid()
	statuses, err := sm.DeleteFolder([]string{f.gcmUid, f.rootUid, unknownUid, f.cbcUid}, false)
	if err != nil {
		t.Fatalf("DeleteFolder failed: %v", err)
	}
	uids := deletedUids(t, server)
	if len(uids) != 2 || uids[0] != f.gcmUid || uids[1] != f.cbcUid {
		t.Errorf("want only the two subfolders in the request, got %v", uids)
	}
	want := map[string]string{
		f.gcmUid:   "ok",
		f.cbcUid:   "ok",
		f.rootUid:  sharedFolderStatus(f.rootUid),
		unknownUid: unknownFolderStatus(unknownUid),
	}
	for uid, status := range want {
		if statuses[uid] != status {
			t.Errorf("status of %s: want %q, got %q", uid, status, statuses[uid])
		}
	}
}

// With no subfolder in the list the SDK sends no delete_folder request.
func TestDeleteFolderSendsNothingWithoutSubfolders(t *testing.T) {
	sm, server, f := newDriveSM(t, func(f *foldersFixture) []interface{} { return nil })
	unknownUid, _ := GetRandomUid()
	statuses, err := sm.DeleteFolder([]string{f.rootUid, unknownUid}, true)
	if err != nil {
		t.Fatalf("DeleteFolder failed: %v", err)
	}
	if len(server.deletes) != 0 {
		t.Errorf("want no delete_folder request, got %d", len(server.deletes))
	}
	if statuses[f.rootUid] != sharedFolderStatus(f.rootUid) || statuses[unknownUid] != unknownFolderStatus(unknownUid) {
		t.Errorf("unexpected statuses: %v", statuses)
	}
}

func TestDeleteFolderChecksTypeOfRequestedRoot(t *testing.T) {
	for _, tc := range []struct {
		name       string
		listed     bool
		data       string
		wantStatus func(string) string
	}{
		{"classic", true, "", sharedFolderStatus},
		{"NSF", true, "opaque", unknownFolderStatus},
		{"unknown", false, "", unknownFolderStatus},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sm, server, f := newFolderWriteLookupSM(t)
			setFoldersResponse(t, f, paddedLookupRoot(t, f, f.rootKey, `{"name":"root"}`))
			server.secretResponse = lookupReply(t)
			if tc.listed {
				server.secretResponse = lookupReply(t, map[string]interface{}{"folderUid": f.rootUid, "data": tc.data})
			}

			statuses, err := sm.DeleteFolder([]string{f.rootUid}, false)
			if err != nil {
				t.Fatal(err)
			}
			requireFolderLookup(t, server, f.rootUid)
			if len(server.deletes) != 0 || statuses[f.rootUid] != tc.wantStatus(f.rootUid) {
				t.Errorf("Expected a local result for the root. Got %v. Requests: %v.", statuses, server.calls)
			}
		})
	}
}

// A list of subfolders only goes to the server whole, with forceDeletion kept.
func TestDeleteFolderPassesSubfoldersThrough(t *testing.T) {
	sm, server, f := newDriveSM(t, func(f *foldersFixture) []interface{} { return nil })
	statuses, err := sm.DeleteFolder([]string{f.gcmUid, f.cbcUid}, true)
	if err != nil {
		t.Fatalf("DeleteFolder failed: %v", err)
	}
	if uids := deletedUids(t, server); len(uids) != 2 {
		t.Errorf("want both subfolders in the request, got %v", uids)
	}
	if server.deletes[0]["forceDeletion"] != true {
		t.Error("forceDeletion must reach the server")
	}
	if statuses[f.gcmUid] != "ok" || statuses[f.cbcUid] != "ok" {
		t.Errorf("unexpected statuses: %v", statuses)
	}
}
