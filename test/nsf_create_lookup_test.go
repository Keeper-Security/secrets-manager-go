package test

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

type recordLookupTransport func(*http.Request) (*http.Response, error)

func (f recordLookupTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func recordLookupKey(t *testing.T) []byte {
	t.Helper()
	key, err := ksm.GenerateRandomBytes(32)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestCreateLookupUsesMarkedEntry(t *testing.T) {
	for _, tc := range []struct {
		name    string
		order   []string
		refused bool
	}{
		{name: "classic first", order: []string{"classic", "drive"}},
		{name: "classic last", order: []string{"drive", "classic"}},
		{name: "usable NSF key first", order: []string{"drive", "unreadable", "classic"}},
		{name: "usable NSF key last", order: []string{"unreadable", "classic", "drive"}},
		{name: "no usable NSF key", order: []string{"classic", "unreadable", "missing", "classic"}, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uid := ksm.GenerateUid()
			driveKey := recordLookupKey(t)
			classicKey := recordLookupKey(t)
			sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} {
				classic := topLevelGcmFolder(t, f, uid, classicKey)
				setFoldersResponse(t, f, classic)
				delete(classic, "data")
				entries := map[string]map[string]interface{}{
					"classic":    classic,
					"drive":      topLevelGcmFolder(t, f, uid, driveKey),
					"unreadable": {"folderUid": uid, "data": "marker", "folderKey": 1},
					"missing":    {"folderUid": uid, "data": "marker"},
				}
				list := make([]interface{}, 0, len(tc.order))
				for _, entry := range tc.order {
					list = append(list, entries[entry])
				}
				return list
			})
			_, err := sm.CreateSecretWithRecordData("", uid, newCreateData())
			if tc.refused {
				if err == nil || len(server.creates) != 0 {
					t.Fatalf("Expected an error and no create request. Got error %v and %d requests.", err, len(server.creates))
				}
				return
			}
			if err != nil || len(server.creates) != 1 {
				t.Fatalf("Expected one create request. Got error %v and %d requests.", err, len(server.creates))
			}
			requireDriveBody(t, server.creates[0], driveKey)
		})
	}
}

func TestCreateLookupKeepsListedClassicFolderWithUnreadableKey(t *testing.T) {
	uid := ksm.GenerateUid()
	key := recordLookupKey(t)
	sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} {
		setFoldersResponse(t, f, topLevelGcmFolder(t, f, uid, key))
		return []interface{}{map[string]interface{}{"folderUid": uid, "folderKey": "unreadable"}}
	})
	if _, err := sm.CreateSecretWithRecordDataAndOptions(createOptionsFor(uid, ""), newCreateData(), nil); err != nil {
		t.Fatal(err)
	}
	if len(server.creates) != 1 {
		t.Fatalf("Expected one create request. Got %d.", len(server.creates))
	}
	wrapped, _ := server.creates[0]["folderKey"].(string)
	if recordKey, err := ksm.Decrypt(ksm.Base64ToBytes(wrapped), key); err != nil || len(recordKey) != 32 {
		t.Fatal("The classic request must use the key from get_folders.")
	}
}

func TestRecordCreateChecksRootWithoutMetadata(t *testing.T) {
	for _, tc := range []struct {
		name      string
		listed    string
		emptyData bool
		subfolder bool
	}{
		{name: "listed classic root", listed: "classic"},
		{name: "listed classic root with empty data", listed: "classic", emptyData: true},
		{name: "listed NSF root", listed: "NSF"},
		{name: "unlisted root"},
		{name: "unlisted root with a known subfolder", subfolder: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			driveKey := recordLookupKey(t)
			sm, server, f := newDriveSM(t, func(f *foldersFixture) []interface{} {
				damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
					root := entries[rootEntry].(map[string]interface{})
					if tc.emptyData {
						root["data"] = ""
					} else {
						delete(root, "data")
					}
				})
				switch tc.listed {
				case "classic":
					return []interface{}{map[string]interface{}{"folderUid": f.rootUid}}
				case "NSF":
					return []interface{}{topLevelGcmFolder(t, f, f.rootUid, driveKey)}
				default:
					return []interface{}{}
				}
			})
			target := ""
			want := []interface{}{f.rootUid}
			if tc.subfolder {
				target = f.gcmUid
				want = append(want, target)
			}
			_, err := sm.CreateSecretWithRecordDataAndOptions(createOptionsFor(f.rootUid, target), newCreateData(), nil)
			if len(server.getSecrets) != 1 {
				t.Fatalf("Expected one folder lookup. Got %d.", len(server.getSecrets))
			}
			filter, _ := server.getSecrets[0]["requestedFolders"].([]interface{})
			if !slices.Equal(filter, want) {
				t.Errorf("Expected the folder filter %v. Got %v.", want, filter)
			}
			if tc.listed == "" {
				if err == nil || len(server.creates) != 0 {
					t.Fatalf("Expected an error and no create request. Got error %v and %d requests.", err, len(server.creates))
				}
				return
			}
			if err != nil || len(server.creates) != 1 {
				t.Fatalf("Expected one create request. Got error %v and %d requests.", err, len(server.creates))
			}
			if tc.listed == "NSF" {
				requireDriveBody(t, server.creates[0], driveKey)
			} else {
				wrapped, _ := server.creates[0]["folderKey"].(string)
				if recordKey, err := ksm.Decrypt(ksm.Base64ToBytes(wrapped), f.rootKey); err != nil || len(recordKey) != 32 {
					t.Fatal("The classic request must use the key from get_folders.")
				}
			}
		})
	}
}

func TestCreateWithRecordDataCanWriteFirstRecordInNsfFolder(t *testing.T) {
	uid := ksm.GenerateUid()
	recordUid := ksm.GenerateUid()
	key := recordLookupKey(t)
	sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} {
		setFoldersResponse(t, f, topLevelGcmFolder(t, f, uid, key))
		return nil
	})
	created, err := sm.CreateSecretWithRecordData(recordUid, uid, newCreateData())
	if err != nil || created != recordUid || len(server.creates) != 1 {
		t.Fatalf("Expected one create request for the new UID. Got UID %s, error %v, and %d requests.", created, err, len(server.creates))
	}
	requireDriveBody(t, server.creates[0], key)
	if len(server.getSecrets) != 1 {
		t.Fatalf("Expected one lookup. Got %d.", len(server.getSecrets))
	}
	filter, _ := server.getSecrets[0]["requestedFolders"].([]interface{})
	if len(filter) != 1 || filter[0] != uid {
		t.Fatalf("Expected a lookup for the target folder only. Got %v.", filter)
	}
}

func TestRecordCreateLookupUsesNoCache(t *testing.T) {
	uid := ksm.GenerateUid()
	key := recordLookupKey(t)
	sm, server, f := newDriveSM(t, func(f *foldersFixture) []interface{} {
		setFoldersResponse(t, f, topLevelGcmFolder(t, f, uid, key))
		return nil
	})
	cache := &memCache{}
	sm.SetCache(cache)
	full := NewMockResponse(nil, http.StatusOK, nil)
	full.AddRecord("First record", "login", "", nil, nil)
	full.AddRecord("Second record", "login", "", nil, nil)
	var err error
	server.secretResponse, err = json.Marshal(full.Dump(f.appKey, nil))
	if err != nil {
		t.Fatal(err)
	}
	if records, err := sm.GetSecrets(nil); err != nil || len(records) != 2 {
		t.Fatalf("Expected a snapshot with two records. Got %d records and error %v.", len(records), err)
	}
	snapshot := bytes.Clone(cache.data)
	server.secretResponse = []byte(`{"folders":[]}`)
	for _, call := range []struct {
		name   string
		create func() (string, error)
	}{
		{name: "with options", create: func() (string, error) {
			return sm.CreateSecretWithRecordDataAndOptions(createOptionsFor(uid, ""), newCreateData(), nil)
		}},
		{name: "without options", create: func() (string, error) {
			return sm.CreateSecretWithRecordData("", uid, newCreateData())
		}},
	} {
		t.Run(call.name, func(t *testing.T) {
			before := len(server.creates)
			(*Ctx).Transport = recordLookupTransport(func(req *http.Request) (*http.Response, error) {
				if strings.HasSuffix(req.URL.Path, "/get_secret") {
					return nil, errors.New("lookup not available")
				}
				return server.RoundTrip(req)
			})
			if _, err := call.create(); err == nil || !strings.Contains(err.Error(), "lookup not available") {
				t.Fatalf("Expected the lookup error. Got %v.", err)
			}
			if len(server.creates) != before {
				t.Fatal("The SDK sent a create request after the lookup failed.")
			}
			(*Ctx).Transport = server
			if _, err := call.create(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(cache.data, snapshot) {
				t.Fatal("The filtered lookup changed the offline snapshot.")
			}
		})
	}
	(*Ctx).Transport = networkErrorTransport{}
	if records, err := sm.GetSecrets(nil); err != nil || len(records) != 2 {
		t.Fatalf("Expected two records from the offline snapshot. Got %d records and error %v.", len(records), err)
	}
}

func TestRecordCreateLookupRejectsMalformedFolderList(t *testing.T) {
	for name, body := range map[string]string{
		"non-array list": `{"folders":{}}`,
		"non-object row": `{"folders":[false]}`,
		"null row":       `{"folders":[null]}`,
		"missing UID":    `{"folders":[{}]}`,
		"non-text UID":   `{"folders":[{"folderUid":7,"data":"marker"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			uid := ksm.GenerateUid()
			key := recordLookupKey(t)
			sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} {
				setFoldersResponse(t, f, topLevelGcmFolder(t, f, uid, key))
				return nil
			})
			server.secretResponse = []byte(body)
			if _, err := sm.CreateSecretWithRecordData("", uid, newCreateData()); err == nil || len(server.creates) != 0 {
				t.Fatalf("Expected an error and no create request. Got error %v and %d requests.", err, len(server.creates))
			}
		})
	}
}

func TestRecordCreateCompletesBindBeforeWrite(t *testing.T) {
	for _, tc := range []struct {
		name           string
		supplied       bool
		finishResponse string
		interrupted    bool
	}{
		{name: "read folder list"},
		{name: "supplied folder list", supplied: true},
		{name: "invalid bind response", supplied: true, finishResponse: `{"folders":{}}`},
		{name: "retry with supplied folders", supplied: true, interrupted: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			saved := (*Ctx).Transport
			t.Cleanup(func() { (*Ctx).Transport = saved })
			sm, config, f, bind := newJustBoundSM(t)
			uid := ksm.GenerateUid()
			key := recordLookupKey(t)
			setFoldersResponse(t, f, topLevelGcmFolder(t, f, uid, key))
			drive := &driveServer{secretResponse: []byte(`{"folders":[]}`)}
			if tc.finishResponse != "" {
				bind.finishResponse = []byte(tc.finishResponse)
			}
			(*Ctx).Transport = recordLookupTransport(func(req *http.Request) (*http.Response, error) {
				if strings.HasSuffix(req.URL.Path, "/get_folders") {
					return bind.RoundTrip(req)
				}
				if !bind.bindFinished {
					t.Error("The SDK sent a request before the bind was complete.")
					return nil, errors.New("binding is not complete")
				}
				return drive.RoundTrip(req)
			})

			var folders []*ksm.KeeperFolder
			if tc.supplied {
				folders = []*ksm.KeeperFolder{{FolderUid: uid, FolderKey: key, IsDrive: true}}
			}
			wantReads := 2
			if tc.interrupted {
				bind.finishError = errors.New("mock connection error")
				_, err := sm.CreateSecretWithRecordDataAndOptions(createOptionsFor(uid, ""), newCreateData(), folders)
				if err == nil || len(drive.creates) != 0 || len(bind.getFolders) != 2 || bind.bindFinished {
					t.Fatal("The SDK must not send a create request after an interrupted bind.")
				}
				bind.finishError = nil
				reloaded := ksm.NewMemoryKeyValueStorage(config.ReadStorage())
				sm = ksm.NewSecretsManager(&ksm.ClientOptions{Config: reloaded}, Ctx)
				wantReads++
			}
			_, err := sm.CreateSecretWithRecordDataAndOptions(createOptionsFor(uid, ""), newCreateData(), folders)
			if len(bind.getFolders) != wantReads || !bind.bindFinished {
				t.Fatalf("Expected %d bind requests. Got %d.", wantReads, len(bind.getFolders))
			}
			if tc.finishResponse != "" {
				if err == nil || len(drive.creates) != 0 {
					t.Fatalf("Expected a bind error and no create request. Got error %v and %d requests.", err, len(drive.creates))
				}
				return
			}
			if err != nil || len(drive.creates) != 1 {
				t.Fatalf("Expected one create request after the bind. Got error %v and %d requests.", err, len(drive.creates))
			}
			requireDriveBody(t, drive.creates[0], key)
		})
	}
}
