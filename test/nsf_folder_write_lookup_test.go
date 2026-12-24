package test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"path"
	"slices"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

const lookupTestFolderName = "new name"

type folderWriteLookupServer struct {
	*driveServer
	calls         []string
	folderCreates []map[string]interface{}
	lookupError   error
}

func (s *folderWriteLookupServer) RoundTrip(req *http.Request) (*http.Response, error) {
	endpoint := path.Base(req.URL.Path)
	s.calls = append(s.calls, endpoint)
	if endpoint == "get_secret" && s.lookupError != nil {
		return nil, s.lookupError
	}
	if endpoint == "create_folder" {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		plain, err := ksm.Decrypt(body, (*Ctx).TransmissionKey.Key)
		if err != nil {
			return nil, err
		}
		var payload map[string]interface{}
		if err := json.Unmarshal(plain, &payload); err != nil {
			return nil, err
		}
		s.folderCreates = append(s.folderCreates, payload)
	}
	return s.driveServer.RoundTrip(req)
}

func newFolderWriteLookupSM(t *testing.T) (*ksm.SecretsManager, *folderWriteLookupServer, *foldersFixture) {
	t.Helper()
	sm, drive, f := newDriveSM(t, func(*foldersFixture) []interface{} { return nil })
	server := &folderWriteLookupServer{driveServer: drive}
	(*Ctx).Transport = server
	return sm, server, f
}

func paddedLookupRoot(t *testing.T, f *foldersFixture, key []byte, metadata string) map[string]interface{} {
	t.Helper()
	wrapped, err := ksm.EncryptAesGcm(key, f.appKey)
	if err != nil {
		t.Fatal(err)
	}
	data, err := ksm.EncryptAesGcm([]byte(metadata), key)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]interface{}{
		"folderUid": f.rootUid,
		"folderKey": ksm.BytesToUrlSafeStr(wrapped),
		"data":      ksm.BytesToUrlSafeStr(padZeros(data, 255)),
	}
}

func lookupReply(t *testing.T, entries ...map[string]interface{}) []byte {
	t.Helper()
	if entries == nil {
		entries = []map[string]interface{}{}
	}
	reply, err := json.Marshal(map[string]interface{}{"folders": entries})
	if err != nil {
		t.Fatal(err)
	}
	return reply
}

func requireFolderLookup(t *testing.T, server *folderWriteLookupServer, uids ...string) {
	t.Helper()
	if len(server.getSecrets) != 1 {
		t.Fatalf("Expected one get_secret request. Got %v.", server.calls)
	}
	payload := server.getSecrets[0]
	filter, _ := payload["requestedFolders"].([]interface{})
	want := make(map[string]bool, len(uids))
	for _, uid := range uids {
		want[uid] = true
	}
	for _, item := range filter {
		uid, _ := item.(string)
		if !want[uid] {
			t.Fatalf("Unexpected or repeated UID in requestedFolders: %v.", filter)
		}
		delete(want, uid)
	}
	if len(want) != 0 {
		t.Fatalf("requestedFolders must include all target UIDs. Got %v.", filter)
	}
	if records, _ := payload["requestedRecords"].([]interface{}); len(records) != 0 {
		t.Error("The lookup must not request individual records.")
	}
	if key, _ := payload["publicKey"].(string); key != "" {
		t.Error("The lookup must not start a bind.")
	}
}

func requireNoFolderWrite(t *testing.T, server *folderWriteLookupServer, err error, refusal string) {
	t.Helper()
	if err == nil || (refusal != "" && err.Error() != refusal) {
		t.Errorf("Expected the SDK to refuse the write. Got error %v.", err)
	}
	if len(server.folderCreates)+len(server.updates)+len(server.deletes) != 0 {
		t.Errorf("The SDK sent a write request. Got %v.", server.calls)
	}
}

func requireCbcFolderCreate(t *testing.T, server *folderWriteLookupServer, f *foldersFixture, parentUid string) {
	t.Helper()
	if len(server.folderCreates) != 1 || len(server.updates) != 0 {
		t.Fatalf("Expected one create_folder request. Got %v.", server.calls)
	}
	payload := server.folderCreates[0]
	if payload["sharedFolderUid"] != f.rootUid || payload["parentUid"] != parentUid {
		t.Error("The create request must use the requested shared folder and parent.")
	}
	rawKey, _ := payload["sharedFolderKey"].(string)
	wrapped := ksm.UrlSafeStrToBytes(rawKey)
	if len(wrapped) != 64 {
		t.Fatalf("Expected a 64-byte AES-CBC key wrap. Got %d bytes.", len(wrapped))
	}
	key, err := ksm.DecryptAesCbc(wrapped, f.rootKey)
	if err != nil || len(key) != 32 {
		t.Fatal("The shared folder key did not unwrap the new folder key.")
	}
	rawData, _ := payload["data"].(string)
	data := ksm.UrlSafeStrToBytes(rawData)
	if len(data) <= 16 || len(data)%16 != 0 {
		t.Fatalf("Expected AES-CBC folder data. Got %d encrypted bytes.", len(data))
	}
	if got := decodeData(t, payload, key, false); len(got) != 1 || got["name"] != lookupTestFolderName {
		t.Error("The folder data must contain only the requested name.")
	}
}

func runFolderWrite(sm *ksm.SecretsManager, route, uid string, folders []*ksm.KeeperFolder) error {
	if route == "create_folder" {
		_, err := sm.CreateFolder(ksm.CreateOptions{FolderUid: uid}, lookupTestFolderName, folders)
		return err
	}
	return sm.UpdateFolder(uid, lookupTestFolderName, folders)
}

func TestFolderWritesResolveGcmRoot(t *testing.T) {
	cases := []struct {
		name    string
		listed  bool
		hasData bool
		data    interface{}
		classic bool
	}{
		{name: "listed NSF", listed: true, hasData: true, data: "unreadable"},
		{name: "empty NSF"},
		{name: "classic omitted data", listed: true, classic: true},
		{name: "classic null data", listed: true, hasData: true, classic: true},
		{name: "classic empty data", listed: true, hasData: true, data: "", classic: true},
	}
	for _, op := range []struct{ route, refusal string }{
		{"create_folder", createFolderRefused},
		{"update_folder", updateFolderRefused},
	} {
		for _, list := range []string{"nil", "GetFolders"} {
			for _, tc := range cases {
				t.Run(op.route+"/"+list+"/"+tc.name, func(t *testing.T) {
					sm, server, f := newFolderWriteLookupSM(t)
					root := paddedLookupRoot(t, f, f.rootKey, `{"name":"cached","color":"blue"}`)
					setFoldersResponse(t, f, root)
					var folders []*ksm.KeeperFolder
					if list == "GetFolders" {
						var err error
						folders, err = sm.GetFolders()
						if err != nil {
							t.Fatal(err)
						}
						if listed := findFolder(folders, f.rootUid); listed == nil || !listed.UseGcm || listed.IsDrive {
							t.Fatal("Expected an unclassified GCM root in the default folder list.")
						}
					}
					key := f.rootKey
					if op.route == "update_folder" {
						key = bytes.Repeat([]byte{9}, 32)
						root = paddedLookupRoot(t, f, key, richFolderData)
						setFoldersResponse(t, f, root)
					}
					server.secretResponse = lookupReply(t, map[string]interface{}{"folderUid": f.gcmUid})
					if tc.listed {
						entry := map[string]interface{}{"folderUid": f.rootUid, "folderKey": root["folderKey"]}
						if tc.hasData {
							entry["data"] = tc.data
						}
						if !tc.classic {
							entry["folderKey"] = "unreadable"
						}
						server.secretResponse = lookupReply(t, entry)
					}

					err := runFolderWrite(sm, op.route, f.rootUid, folders)
					requireFolderLookup(t, server, f.rootUid)
					if !tc.classic {
						refusal := ""
						if tc.listed {
							refusal = op.refusal
						}
						requireNoFolderWrite(t, server, err, refusal)
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if op.route == "create_folder" {
						requireCbcFolderCreate(t, server, f, "")
						return
					}
					if len(server.updates) != 1 || len(server.folderCreates) != 0 {
						t.Fatalf("Expected one update_folder request. Got %v.", server.calls)
					}
					if server.updates[0]["folderUid"] != f.rootUid {
						t.Error("The update request must name the requested folder.")
					}
					assertOnlyNameChanged(t, decodeData(t, server.updates[0], key, true), richFolderData, lookupTestFolderName)
				})
			}
		}
	}
}

func TestCreateFolderChecksDistinctSubfolder(t *testing.T) {
	for _, classic := range []bool{false, true} {
		name := "NSF target not in the list"
		if classic {
			name = "classic target found on refresh"
		}
		t.Run(name, func(t *testing.T) {
			sm, server, f := newFolderWriteLookupSM(t)
			root := paddedLookupRoot(t, f, f.rootKey, `{"name":"root"}`)
			damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
				entries[rootEntry] = root
			})
			folders, err := sm.GetFolders()
			if err != nil {
				t.Fatal(err)
			}
			folders = []*ksm.KeeperFolder{findFolder(folders, f.rootUid)}
			if folders[0] == nil {
				t.Fatal("The default list did not include the shared root.")
			}
			server.calls = nil
			classicRoot := map[string]interface{}{"folderUid": f.rootUid, "folderKey": root["folderKey"]}
			subUid := f.cbcUid
			server.secretResponse = lookupReply(t, classicRoot)
			if !classic {
				subUid, _ = GetRandomUid()
				server.secretResponse = lookupReply(t, classicRoot, map[string]interface{}{"folderUid": subUid, "data": "unreadable"})
			}
			_, err = sm.CreateFolder(ksm.CreateOptions{FolderUid: f.rootUid, SubFolderUid: subUid}, lookupTestFolderName, folders)
			if classic {
				requireFolderLookup(t, server, f.rootUid)
				if err != nil {
					t.Fatal(err)
				}
				requireCbcFolderCreate(t, server, f, subUid)
			} else {
				requireNoFolderWrite(t, server, err, "")
				if len(server.getSecrets) != 0 {
					t.Errorf("The SDK must reject an unlisted target before the type check. Got %v.", server.calls)
				}
			}
			reads := 0
			for _, call := range server.calls {
				if call == "get_folders" {
					reads++
				}
			}
			if reads != 1 {
				t.Errorf("Expected one get_folders refresh for the missing target. Got %v.", server.calls)
			}
		})
	}
}

func TestCreateFolderWithOutOfOrderClassicSubfolder(t *testing.T) {
	for _, list := range []string{"nil", "GetFolders"} {
		t.Run(list, func(t *testing.T) {
			sm, server, f := newFolderWriteLookupSM(t)
			damageResponse(t, f, func(resp map[string]interface{}, entries []interface{}) {
				resp["folders"] = []interface{}{entries[cbcEntry], entries[rootEntry], entries[gcmEntry]}
			})
			var folders []*ksm.KeeperFolder
			if list == "GetFolders" {
				listed, err := sm.GetFolders()
				if err != nil {
					t.Fatal(err)
				}
				root := findFolder(listed, f.rootUid)
				if root == nil || !bytes.Equal(root.FolderKey, f.rootKey) {
					t.Fatal("Expected the shared root and its key in the folder list.")
				}
				folders = []*ksm.KeeperFolder{root}
				server.calls = nil
			}

			options := ksm.CreateOptions{FolderUid: f.rootUid, SubFolderUid: f.cbcUid}
			if _, err := sm.CreateFolder(options, lookupTestFolderName, folders); err != nil {
				t.Fatalf("CreateFolder failed. Requests: %v. Error: %v.", server.calls, err)
			}
			want := []string{"get_folders", "create_folder"}
			if !slices.Equal(server.calls, want) {
				t.Errorf("Expected requests %v. Got %v.", want, server.calls)
			}
			requireCbcFolderCreate(t, server, f, f.cbcUid)
		})
	}
}

func TestCreateFolderChecksChildWithInvalidRootParent(t *testing.T) {
	for _, nonText := range []bool{false, true} {
		name := "conflicting parent"
		if nonText {
			name = "non-text parent"
		}
		t.Run(name, func(t *testing.T) {
			sm, server, f := newFolderWriteLookupSM(t)
			damageResponse(t, f, func(resp map[string]interface{}, entries []interface{}) {
				duplicate := map[string]interface{}{"folderUid": f.rootUid, "parent": f.gcmUid}
				if nonText {
					duplicate["parent"] = 42
				}
				resp["folders"] = []interface{}{entries[cbcEntry], entries[rootEntry], duplicate, entries[gcmEntry]}
			})
			server.secretResponse = lookupReply(t)

			options := ksm.CreateOptions{FolderUid: f.rootUid, SubFolderUid: f.cbcUid}
			_, err := sm.CreateFolder(options, lookupTestFolderName, nil)
			requireNoFolderWrite(t, server, err, "")
			if !slices.Equal(server.calls, []string{"get_folders"}) {
				t.Errorf("Expected only get_folders. Got %v.", server.calls)
			}
		})
	}
}

type bindFolderWriteServer struct {
	*bindServer
	calls []string
}

func (s *bindFolderWriteServer) RoundTrip(req *http.Request) (*http.Response, error) {
	s.calls = append(s.calls, path.Base(req.URL.Path))
	return s.bindServer.RoundTrip(req)
}

func TestCreateFolderBindsWithSuppliedKey(t *testing.T) {
	saved := (*Ctx).Transport
	t.Cleanup(func() { (*Ctx).Transport = saved })
	sm, config, f, bind := newJustBoundSM(t)
	server := &bindFolderWriteServer{bindServer: bind}
	(*Ctx).Transport = server
	folders := []*ksm.KeeperFolder{{FolderUid: f.rootUid, FolderKey: f.rootKey}}

	if err := runFolderWrite(sm, "create_folder", f.rootUid, folders); err != nil {
		t.Fatalf("CreateFolder failed. Requests: %v. Error: %v.", server.calls, err)
	}
	want := []string{"get_folders", "get_folders", "create_folder"}
	if !slices.Equal(server.calls, want) {
		t.Fatalf("Expected requests %v. Got %v.", want, server.calls)
	}
	if key, _ := server.getFolders[0]["publicKey"].(string); key == "" {
		t.Error("The first get_folders request must include the public key.")
	}
	if key, _ := server.getFolders[1]["publicKey"].(string); key != "" {
		t.Error("The second get_folders request must not include the public key.")
	}
	if !bytes.Equal(ksm.Base64ToBytes(config.Get(ksm.KEY_APP_KEY)), f.appKey) || config.Get(ksm.KEY_CLIENT_KEY) != "" {
		t.Error("The bind must store the app key and remove the client key.")
	}
}

type folderWriteLookupCache struct {
	memCache
	reads, saves int
}

func (c *folderWriteLookupCache) GetCachedValue() ([]byte, error) {
	c.reads++
	return c.memCache.GetCachedValue()
}

func (c *folderWriteLookupCache) SaveCachedValue(data []byte) error {
	c.saves++
	return c.memCache.SaveCachedValue(data)
}

func TestFolderWriteLookupDoesNotUseRecordCache(t *testing.T) {
	for _, route := range []string{"create_folder", "update_folder", "delete_folder"} {
		t.Run(route, func(t *testing.T) {
			sm, server, f := newFolderWriteLookupSM(t)
			root := paddedLookupRoot(t, f, f.rootKey, richFolderData)
			damageResponse(t, f, func(_ map[string]interface{}, entries []interface{}) {
				entries[rootEntry] = root
			})
			write := func() error {
				if route == "delete_folder" {
					_, err := sm.DeleteFolder([]string{f.cbcUid}, false)
					return err
				}
				return runFolderWrite(sm, route, f.rootUid, nil)
			}
			server.secretResponse = lookupReply(t, map[string]interface{}{
				"folderUid": f.rootUid,
				"folderKey": root["folderKey"],
			})
			cache := &folderWriteLookupCache{}
			sm.SetCache(cache)
			if _, err := sm.GetSecrets(nil); err != nil {
				t.Fatal(err)
			}
			if cache.saves != 1 || len(cache.data) == 0 {
				t.Fatal("The first get_secret request did not fill the cache.")
			}
			saved := bytes.Clone(cache.data)
			server.getSecrets = nil

			server.secretResponse = lookupReply(t, map[string]interface{}{
				"folderUid": f.rootUid,
				"data":      42,
			})
			requireNoFolderWrite(t, server, write(), "")
			requireFolderLookup(t, server, f.rootUid)

			server.calls = nil
			server.lookupError = errors.New("mock lookup failed")
			requireNoFolderWrite(t, server, write(), "")
			if len(server.calls) == 0 || server.calls[len(server.calls)-1] != "get_secret" {
				t.Errorf("Expected a fresh lookup. Got %v.", server.calls)
			}
			if cache.reads != 0 || cache.saves != 1 || !bytes.Equal(cache.data, saved) {
				t.Error("The lookup must not read or change the record cache.")
			}
		})
	}
}
