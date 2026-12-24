package test

// CreateFolder uses AES-CBC for the key and data of a classic subfolder.
// This format lets Go SDK 1.7.0 and Keeper Commander open the subfolder.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

// requestCapture records the body of every request that passes through the shared test transport.
type requestCapture struct {
	inner  http.RoundTripper
	bodies [][]byte
}

func (c *requestCapture) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		c.bodies = append(c.bodies, body)
		req.Body = io.NopCloser(bytes.NewReader(body))
	}
	return c.inner.RoundTrip(req)
}

// createFolderRequest runs CreateFolder against the mock server and returns the decoded
// create_folder payload plus the shared folder key used to build it.
func createFolderRequest(t *testing.T, name string) (payload map[string]interface{}, sharedFolderKey []byte) {
	t.Helper()
	sm, server, f := newFolderWriteLookupSM(t)
	folders := []*ksm.KeeperFolder{{FolderUid: f.rootUid, FolderKey: f.rootKey}}
	if _, err := sm.CreateFolder(ksm.CreateOptions{FolderUid: f.rootUid}, name, folders); err != nil {
		t.Fatalf("CreateFolder failed: %v", err)
	}
	want := []string{"get_folders", "create_folder"}
	if !slices.Equal(server.calls, want) || len(server.folderCreates) != 1 {
		t.Fatalf("Expected requests %v. Got %v.", want, server.calls)
	}
	return server.folderCreates[0], f.rootKey
}

// Check that the wrapped folder key is 64 bytes and uses AES-CBC.
func TestCreateFolderWrapsKeyWithCbc(t *testing.T) {
	payload, sharedFolderKey := createFolderRequest(t, "KSM-1850 key wrap")

	wrapped := ksm.UrlSafeStrToBytes(payload["sharedFolderKey"].(string))
	if len(wrapped) != 64 {
		t.Fatalf("wrapped folder key: want 64 bytes (AES-CBC), got %d", len(wrapped))
	}
	folderKey, err := ksm.DecryptAesCbc(wrapped, sharedFolderKey)
	if err != nil || len(folderKey) != 32 {
		t.Fatalf("AES-CBC must unwrap a 32-byte folder key, got %d bytes (err %v)", len(folderKey), err)
	}
	if _, err := ksm.Decrypt(wrapped, sharedFolderKey); err == nil {
		t.Error("AES-GCM must not unwrap the folder key")
	}
}

// Check that the folder data uses AES-CBC and contains the requested name.
// Use the key length to select the key cipher without relying on the key test.
func TestCreateFolderDataIsCbc(t *testing.T) {
	const name = "KSM-1850 data cipher"
	payload, sharedFolderKey := createFolderRequest(t, name)

	wrapped := ksm.UrlSafeStrToBytes(payload["sharedFolderKey"].(string))
	var folderKey []byte
	var err error
	if len(wrapped) == 60 {
		folderKey, err = ksm.Decrypt(wrapped, sharedFolderKey)
	} else {
		folderKey, err = ksm.DecryptAesCbc(wrapped, sharedFolderKey)
	}
	if err != nil {
		t.Fatalf("cannot unwrap the folder key: %v", err)
	}

	data := ksm.UrlSafeStrToBytes(payload["data"].(string))
	// DecryptAesCbc panics on input that is not a whole number of 16-byte blocks, which is what an
	// AES-GCM value (12-byte nonce, 16-byte tag) looks like.
	if len(data) <= 16 || len(data)%16 != 0 {
		t.Fatalf("folder data is %d bytes, not an AES-CBC value (16-byte IV plus whole blocks)", len(data))
	}
	plain, err := ksm.DecryptAesCbc(data, folderKey)
	if err != nil {
		t.Fatalf("folder data must decrypt with AES-CBC: %v", err)
	}
	var meta struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(plain, &meta); err != nil || meta.Name != name {
		t.Errorf("want name %q, got %q (err %v)", name, meta.Name, err)
	}
	if _, err := ksm.Decrypt(data, folderKey); err == nil {
		t.Error("AES-GCM must not decrypt the folder data")
	}
}
