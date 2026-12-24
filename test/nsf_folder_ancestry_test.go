package test

import (
	"maps"
	"slices"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

func TestCreateFolderChecksCurrentRootWithSuppliedFolders(t *testing.T) {
	sm, server, f := newFolderWriteLookupSM(t)
	folders, err := sm.GetFolders()
	if err != nil {
		t.Fatal(err)
	}
	server.calls = nil

	root := paddedLookupRoot(t, f, f.rootKey, `{"name":"root"}`)
	damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
		entries[rootEntry] = root
	})
	server.secretResponse = lookupReply(t, map[string]interface{}{"folderUid": f.rootUid, "data": "opaque"})

	options := ksm.CreateOptions{FolderUid: f.rootUid, SubFolderUid: f.cbcUid}
	_, err = sm.CreateFolder(options, lookupTestFolderName, folders)
	requireNoFolderWrite(t, server, err, createFolderRefused)
	requireFolderLookup(t, server, f.rootUid)
	want := []string{"get_folders", "get_secret"}
	if !slices.Equal(server.calls, want) {
		t.Errorf("Expected requests %v. Got %v.", want, server.calls)
	}
}

func TestCreateFolderKeepsRootKeyWithoutData(t *testing.T) {
	for _, tc := range []struct {
		name       string
		data       interface{}
		wantCreate bool
	}{
		{name: "omitted", wantCreate: true},
		{name: "empty", data: "", wantCreate: true},
		{name: "unreadable", data: "AQ"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sm, server, f := newFolderWriteLookupSM(t)
			folders, err := sm.GetFolders()
			if err != nil || findFolder(folders, f.rootUid) == nil {
				t.Fatalf("Cannot read the initial folder list. Error: %v.", err)
			}
			server.calls = nil
			damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
				root := entries[rootEntry].(map[string]interface{})
				if tc.data == nil {
					delete(root, "data")
				} else {
					root["data"] = tc.data
				}
			})
			server.secretResponse = lookupReply(t, map[string]interface{}{"folderUid": f.rootUid})

			options := ksm.CreateOptions{FolderUid: f.rootUid}
			_, err = sm.CreateFolder(options, lookupTestFolderName, folders)
			requireFolderLookup(t, server, f.rootUid)
			if !tc.wantCreate {
				requireNoFolderWrite(t, server, err, "")
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			requireCbcFolderCreate(t, server, f, "")
		})
	}
}

func TestUpdateFolderRequiresDataToRenameRoot(t *testing.T) {
	sm, server, f := newFolderWriteLookupSM(t)
	damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
		entries[rootEntry].(map[string]interface{})["data"] = ""
	})
	server.secretResponse = lookupReply(t, map[string]interface{}{"folderUid": f.rootUid})

	err := sm.UpdateFolder(f.rootUid, lookupTestFolderName, nil)
	requireNoFolderWrite(t, server, err, "Unable to update folder - complete folder data for "+f.rootUid+" not found")
	requireFolderLookup(t, server, f.rootUid)
}

func TestCreateFolderRequiresTargetUnderSelectedRoot(t *testing.T) {
	sm, server, f := newFolderWriteLookupSM(t)
	otherUid, _ := GetRandomUid()
	damageResponse(t, f, func(resp map[string]interface{}, entries []interface{}) {
		other := maps.Clone(entries[rootEntry].(map[string]interface{}))
		other["folderUid"] = otherUid
		resp["folders"] = append(entries, other)
	})

	for _, options := range []ksm.CreateOptions{
		{FolderUid: otherUid, SubFolderUid: f.cbcUid},
		{FolderUid: f.cbcUid},
	} {
		server.calls = nil
		_, err := sm.CreateFolder(options, lookupTestFolderName, nil)
		requireNoFolderWrite(t, server, err, "")
		if !slices.Equal(server.calls, []string{"get_folders"}) {
			t.Errorf("Expected only get_folders. Got %v.", server.calls)
		}
	}
}

func TestFolderWritesCheckRootOfNestedFolder(t *testing.T) {
	for _, kind := range []string{"classic", "NSF", "unlisted"} {
		t.Run(kind, func(t *testing.T) {
			sm, server, f := newFolderWriteLookupSM(t)
			root := paddedLookupRoot(t, f, f.rootKey, `{"name":"root"}`)
			damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
				entries[rootEntry] = root
				entries[gcmEntry].(map[string]interface{})["parent"] = f.cbcUid
			})
			classic := map[string]interface{}{"folderUid": f.rootUid}
			switch kind {
			case "classic":
				server.secretResponse = lookupReply(t, classic)
			case "NSF":
				drive := map[string]interface{}{"folderUid": f.rootUid, "data": "opaque"}
				server.secretResponse = lookupReply(t, drive, classic)
			case "unlisted":
				server.secretResponse = lookupReply(t)
			}

			options := ksm.CreateOptions{FolderUid: f.rootUid, SubFolderUid: f.gcmUid}
			_, err := sm.CreateFolder(options, lookupTestFolderName, nil)
			if kind == "classic" {
				if err != nil {
					t.Fatal(err)
				}
				requireCbcFolderCreate(t, server, f, f.gcmUid)
			} else {
				requireNoFolderWrite(t, server, err, "")
			}
			requireFolderLookup(t, server, f.rootUid)
			server.getSecrets = nil

			err = sm.UpdateFolder(f.gcmUid, lookupTestFolderName, nil)
			if kind == "classic" {
				if err != nil || len(server.updates) != 1 {
					t.Fatalf("Expected one update_folder request. Got %v. Error: %v.", server.calls, err)
				}
				payload := server.updates[0]
				if payload["folderUid"] != f.gcmUid || decodeData(t, payload, f.gcmKey, true)["name"] != lookupTestFolderName {
					t.Error("The update must rename the nested folder.")
				}
			} else {
				requireNoFolderWrite(t, server, err, "")
			}
			requireFolderLookup(t, server, f.rootUid)
			server.getSecrets = nil

			statuses, err := sm.DeleteFolder([]string{f.gcmUid}, true)
			if err != nil {
				t.Fatal(err)
			}
			requireFolderLookup(t, server, f.rootUid)
			if kind == "classic" {
				if !slices.Equal(deletedUids(t, server.driveServer), []interface{}{f.gcmUid}) || statuses[f.gcmUid] != "ok" {
					t.Errorf("Expected the SDK to delete the nested folder. Got %v.", statuses)
				}
			} else if len(server.deletes) != 0 || statuses[f.gcmUid] != unknownFolderStatus(f.gcmUid) {
				t.Errorf("Expected a local refusal for the nested folder. Got %v. Requests: %v.", statuses, server.calls)
			}
		})
	}
}

func TestFolderWritesRejectInvalidParentChains(t *testing.T) {
	for _, issue := range []string{"missing parent", "cycle", "conflicting parents", "non-text parent"} {
		t.Run(issue, func(t *testing.T) {
			sm, server, f := newFolderWriteLookupSM(t)
			damageResponse(t, f, func(resp map[string]interface{}, entries []interface{}) {
				entries[gcmEntry].(map[string]interface{})["parent"] = f.cbcUid
				parent := entries[cbcEntry].(map[string]interface{})
				switch issue {
				case "missing parent":
					parent["parent"], _ = GetRandomUid()
				case "cycle":
					parent["parent"] = f.gcmUid
				case "conflicting parents":
					otherUid, _ := GetRandomUid()
					resp["folders"] = append(entries, map[string]interface{}{"folderUid": f.cbcUid, "parent": otherUid})
				case "non-text parent":
					parent["parent"] = 42
				}
			})

			options := ksm.CreateOptions{FolderUid: f.rootUid, SubFolderUid: f.gcmUid}
			_, err := sm.CreateFolder(options, lookupTestFolderName, nil)
			requireNoFolderWrite(t, server, err, "")
			requireNoFolderWrite(t, server, sm.UpdateFolder(f.gcmUid, lookupTestFolderName, nil), "")
			statuses, err := sm.DeleteFolder([]string{f.gcmUid}, true)
			if err != nil || statuses[f.gcmUid] != unknownFolderStatus(f.gcmUid) {
				t.Errorf("Expected a local refusal for the nested folder. Got %v. Error: %v.", statuses, err)
			}
			want := []string{"get_folders", "get_folders", "get_folders"}
			if !slices.Equal(server.calls, want) {
				t.Errorf("Expected requests %v. Got %v.", want, server.calls)
			}
		})
	}
}

func TestDeleteFolderKeepsOnlySubfoldersOfConfirmedRoots(t *testing.T) {
	sm, server, f := newFolderWriteLookupSM(t)
	driveRoot, _ := GetRandomUid()
	driveChild, _ := GetRandomUid()
	drivePeer, _ := GetRandomUid()
	gcmRoot, _ := GetRandomUid()
	gcmChild, _ := GetRandomUid()
	damageResponse(t, f, func(resp map[string]interface{}, entries []interface{}) {
		entries[rootEntry].(map[string]interface{})["parent"] = ""
		drive := paddedLookupRoot(t, f, f.rootKey, `{"name":"drive"}`)
		drive["folderUid"] = driveRoot
		classic := paddedLookupRoot(t, f, f.rootKey, `{"name":"classic"}`)
		classic["folderUid"] = gcmRoot
		resp["folders"] = append(entries, drive, classic,
			map[string]interface{}{"folderUid": driveChild, "parent": driveRoot},
			map[string]interface{}{"folderUid": drivePeer, "parent": driveRoot},
			map[string]interface{}{"folderUid": gcmChild, "parent": gcmRoot},
		)
	})
	server.secretResponse = lookupReply(t,
		map[string]interface{}{"folderUid": driveRoot, "data": "opaque"},
		map[string]interface{}{"folderUid": gcmRoot},
	)

	statuses, err := sm.DeleteFolder([]string{driveChild, f.cbcUid, f.rootUid, gcmChild, driveRoot, gcmRoot, drivePeer, f.gcmUid}, false)
	if err != nil {
		t.Fatal(err)
	}
	requireFolderLookup(t, server, driveRoot, gcmRoot)
	wantUids := []interface{}{f.cbcUid, gcmChild, f.gcmUid}
	if got := deletedUids(t, server.driveServer); !slices.Equal(got, wantUids) {
		t.Errorf("Expected UIDs %v. Got %v.", wantUids, got)
	}
	wantStatuses := map[string]string{
		driveChild: unknownFolderStatus(driveChild),
		driveRoot:  unknownFolderStatus(driveRoot),
		drivePeer:  unknownFolderStatus(drivePeer),
		gcmRoot:    sharedFolderStatus(gcmRoot),
		f.rootUid:  sharedFolderStatus(f.rootUid),
		f.cbcUid:   "ok",
		f.gcmUid:   "ok",
		gcmChild:   "ok",
	}
	if !maps.Equal(statuses, wantStatuses) {
		t.Errorf("Expected statuses %v. Got %v.", wantStatuses, statuses)
	}
}

func TestDeleteFolderStopsWhenTypeCheckReplyIsInvalid(t *testing.T) {
	for name, reply := range map[string]string{
		"null reply":  `null`,
		"null folder": `{"folders":[null]}`,
		"bind reply":  `{"encryptedAppKey":"fixture"}`,
	} {
		t.Run(name, func(t *testing.T) {
			sm, server, f := newFolderWriteLookupSM(t)
			uid := ksm.GenerateUid()
			damageResponse(t, f, func(resp map[string]interface{}, entries []interface{}) {
				root := paddedLookupRoot(t, f, f.rootKey, `{"name":"root"}`)
				root["folderUid"] = uid
				resp["folders"] = append(entries, root)
			})
			server.secretResponse = []byte(reply)

			_, err := sm.DeleteFolder([]string{f.cbcUid, uid}, false)
			requireNoFolderWrite(t, server, err, "")
			requireFolderLookup(t, server, uid)
		})
	}
}
