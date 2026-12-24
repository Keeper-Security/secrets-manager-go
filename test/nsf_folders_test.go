package test

// GetFoldersWithOptions(IncludeNsf()) uses an unfiltered get_secret request to find NSF folders.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

var _ interface {
	GetFolders() ([]*ksm.KeeperFolder, error)
} = (*ksm.SecretsManager)(nil)

// driveServer serves the classic fixture for get_folders and a scripted get_secret response.
type driveServer struct {
	*folderServer
	secretResponse []byte
	getSecrets     []map[string]interface{} // decrypted get_secret payloads
	creates        []map[string]interface{} // decrypted create_secret payloads
	deletes        []map[string]interface{} // decrypted delete_folder payloads
}

func (s *driveServer) RoundTrip(req *http.Request) (*http.Response, error) {
	endpoint := req.URL.Path[strings.LastIndex(req.URL.Path, "/")+1:]
	if endpoint == "delete_folder" {
		key := (*Ctx).TransmissionKey.Key
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		plain, err := ksm.Decrypt(raw, key)
		if err != nil {
			return nil, err
		}
		var payload map[string]interface{}
		if err := json.Unmarshal(plain, &payload); err != nil {
			return nil, err
		}
		s.deletes = append(s.deletes, payload)
		results := []interface{}{}
		uids, _ := payload["folderUids"].([]interface{})
		for _, uid := range uids {
			results = append(results, map[string]interface{}{"folderUid": uid, "responseCode": "ok", "errorMessage": ""})
		}
		resp, _ := json.Marshal(map[string]interface{}{"folders": results})
		body, err := ksm.EncryptAesGcm(resp, key)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
	}
	if endpoint == "create_secret" {
		raw, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		plain, err := ksm.Decrypt(raw, (*Ctx).TransmissionKey.Key)
		if err != nil {
			return nil, err
		}
		var payload map[string]interface{}
		if err := json.Unmarshal(plain, &payload); err != nil {
			return nil, err
		}
		s.creates = append(s.creates, payload)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(nil)), Request: req}, nil
	}
	if endpoint != "get_secret" {
		return s.folderServer.RoundTrip(req)
	}
	key := (*Ctx).TransmissionKey.Key
	raw, err := io.ReadAll(req.Body)
	if err != nil {
		return nil, err
	}
	plain, err := ksm.Decrypt(raw, key)
	if err != nil {
		return nil, err
	}
	var payload map[string]interface{}
	if err := json.Unmarshal(plain, &payload); err != nil {
		return nil, err
	}
	s.getSecrets = append(s.getSecrets, payload)
	body, err := ksm.EncryptAesGcm(s.secretResponse, key)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body)), Request: req}, nil
}

// driveEntry builds an NSF folder entry of a get_secret response. A nil name leaves the data
// unreadable. The name is padded to 255 bytes before encryption, as the server does.
func driveEntry(t *testing.T, f *foldersFixture, uid string, name *string) map[string]interface{} {
	t.Helper()
	folderKey, _ := ksm.GetRandomBytes(32)
	wrapped, err := ksm.EncryptAesGcm(folderKey, f.appKey)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("opaque nsf folder data")
	if name != nil {
		padded := make([]byte, 255)
		copy(padded, `{"name":"`+*name+`"}`)
		if data, err = ksm.EncryptAesGcm(padded, folderKey); err != nil {
			t.Fatal(err)
		}
	}
	return map[string]interface{}{
		"folderUid": uid,
		"folderKey": ksm.BytesToUrlSafeStr(wrapped),
		"data":      ksm.BytesToUrlSafeStr(data),
		"records":   []interface{}{},
	}
}

// newDriveSM wires a client to a driveServer. build receives the fixture, so the NSF entries can
// wrap their folder keys with the same application key.
func newDriveSM(t *testing.T, build func(f *foldersFixture) []interface{}) (*ksm.SecretsManager, *driveServer, *foldersFixture) {
	t.Helper()
	f := newFoldersFixture(t)
	saved := (*Ctx).Transport
	t.Cleanup(func() { (*Ctx).Transport = saved })
	sm, server := newFolderServerSM(f)
	resp, err := json.Marshal(map[string]interface{}{"folders": build(f)})
	if err != nil {
		t.Fatal(err)
	}
	drive := &driveServer{folderServer: server, secretResponse: resp}
	(*Ctx).Transport = drive
	return sm, drive, f
}

func TestGetFoldersIncludeNsfAddsNsfFolders(t *testing.T) {
	name := "drive folder"
	nsfUid, _ := GetRandomUid()
	sm, server, f := newDriveSM(t, func(f *foldersFixture) []interface{} {
		return []interface{}{driveEntry(t, f, nsfUid, &name)}
	})
	folders, err := sm.GetFoldersWithOptions(ksm.IncludeNsf())
	if err != nil {
		t.Fatalf("GetFolders failed: %v", err)
	}
	if len(folders) != 4 {
		t.Fatalf("want 3 classic folders and 1 NSF folder, got %d", len(folders))
	}
	nsf := findFolder(folders, nsfUid)
	if nsf == nil {
		t.Fatal("the NSF folder was not returned")
	}
	if !nsf.IsDrive || nsf.ParentUid != "" || !nsf.UseGcm || nsf.Name != name {
		t.Errorf("NSF folder: IsDrive=%v parent=%q UseGcm=%v name=%q", nsf.IsDrive, nsf.ParentUid, nsf.UseGcm, nsf.Name)
	}
	if len(nsf.FolderKey) != 32 {
		t.Errorf("NSF folder key has %d bytes, want 32", len(nsf.FolderKey))
	}
	for _, uid := range []string{f.rootUid, f.gcmUid, f.cbcUid} {
		if c := findFolder(folders, uid); c == nil || c.IsDrive {
			t.Errorf("classic folder %s must be returned with IsDrive false", uid)
		}
	}
	if len(server.getSecrets) != 1 {
		t.Fatalf("want 1 get_secret request, got %d", len(server.getSecrets))
	}
	// The payload always has both keys. Unfiltered means null.
	for _, key := range []string{"requestedRecords", "requestedFolders"} {
		if list, _ := server.getSecrets[0][key].([]interface{}); len(list) > 0 {
			t.Errorf("the get_secret request must not set %s", key)
		}
	}
}

func TestGetFoldersWithoutOptionSendsNoGetSecret(t *testing.T) {
	name := "drive folder"
	nsfUid, _ := GetRandomUid()
	sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} {
		return []interface{}{driveEntry(t, f, nsfUid, &name)}
	})
	var getFolders func() ([]*ksm.KeeperFolder, error) = sm.GetFolders
	folders, err := getFolders()
	if err != nil {
		t.Fatalf("GetFolders failed: %v", err)
	}
	if len(folders) != 3 || findFolder(folders, nsfUid) != nil {
		t.Errorf("want the 3 classic folders only, got %d", len(folders))
	}
	if len(server.getSecrets) != 0 {
		t.Errorf("want no get_secret request, got %d", len(server.getSecrets))
	}
}

// The NSF copy replaces a classic copy of the same UID, because only the NSF copy has IsDrive.
func TestGetFoldersIncludeNsfReplacesRepeatedUid(t *testing.T) {
	name := "drive copy"
	sm, _, f := newDriveSM(t, func(f *foldersFixture) []interface{} {
		return []interface{}{driveEntry(t, f, f.gcmUid, &name)}
	})
	folders, err := sm.GetFoldersWithOptions(ksm.IncludeNsf())
	if err != nil {
		t.Fatalf("GetFolders failed: %v", err)
	}
	count := 0
	for _, x := range folders {
		if x.FolderUid == f.gcmUid {
			count++
			if !x.IsDrive || x.Name != name {
				t.Errorf("repeated UID: IsDrive=%v name=%q, want the NSF copy", x.IsDrive, x.Name)
			}
		}
	}
	if count != 1 {
		t.Errorf("want the repeated UID once, got %d", count)
	}
}

// A folder whose data the SDK cannot read stays listed as NSF with no name.
func TestGetFoldersIncludeNsfKeepsFolderWithUnreadableData(t *testing.T) {
	nsfUid, _ := GetRandomUid()
	sm, _, _ := newDriveSM(t, func(f *foldersFixture) []interface{} {
		return []interface{}{driveEntry(t, f, nsfUid, nil)}
	})
	folders, err := sm.GetFoldersWithOptions(ksm.IncludeNsf())
	if err != nil {
		t.Fatalf("GetFolders failed: %v", err)
	}
	nsf := findFolder(folders, nsfUid)
	if nsf == nil || !nsf.IsDrive || nsf.Name != "" {
		t.Errorf("want a listed NSF folder with an empty name, got %+v", nsf)
	}
}
