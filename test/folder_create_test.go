package test

// KSM-1850: CreateFolder must write the same ciphers a classic (non-NSF) client writes: the folder
// key wrapped with AES-CBC under the shared folder key (64 bytes), and the folder data encrypted
// with AES-CBC under the folder key. Go 1.7.0 and Commander read a 60-byte GCM key under a classic
// parent as an NSF key and cannot open the folder.

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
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
	configJson := MockConfig{}.MakeJson(MockConfig{}.MakeConfig(nil, "", "", ""))
	sm := ksm.NewSecretsManager(&ksm.ClientOptions{Config: ksm.NewMemoryKeyValueStorage(configJson)}, Ctx)

	capture := &requestCapture{inner: (*Ctx).Transport}
	(*Ctx).Transport = capture

	sharedFolderKey, _ = ksm.GetRandomBytes(32)
	sharedFolderUid, _ := GetRandomUid()
	folders := []*ksm.KeeperFolder{{FolderUid: sharedFolderUid, FolderKey: sharedFolderKey}}

	lookup := NewMockResponse(nil, 200, nil)
	lookup.AddFolder(sharedFolderUid, nil)
	MockResponseQueue.AddMockResponse(lookup)
	MockResponseQueue.AddMockResponse(NewMockResponse([]byte{}, 200, nil))
	if _, err := sm.CreateFolder(ksm.CreateOptions{FolderUid: sharedFolderUid}, name, folders); err != nil {
		t.Fatalf("CreateFolder failed: %v", err)
	}
	if len(capture.bodies) != 2 {
		t.Fatalf("Expected a folder type check and a folder write. Got %d requests.", len(capture.bodies))
	}

	plain, err := ksm.Decrypt(capture.bodies[1], (*Ctx).TransmissionKey.Key)
	if err != nil {
		t.Fatalf("cannot decrypt the request body: %v", err)
	}
	if err := json.Unmarshal(plain, &payload); err != nil {
		t.Fatalf("request body is not JSON: %v", err)
	}
	return payload, sharedFolderKey
}

// KSM-1850 AC1: the wrapped folder key is 64 bytes, the AES-CBC unwraps it with the shared folder
// key, and AES-GCM does not.
func TestCreateFolderWrapsKeyWithCbc(t *testing.T) {
	defer ResetMockResponseQueue()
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

// KSM-1850 AC2: the folder data decrypts with AES-CBC under the folder key to the requested name,
// and AES-GCM does not decrypt it. The key is unwrapped by its length so this test does not depend
// on the key-wrap assertion above.
func TestCreateFolderDataIsCbc(t *testing.T) {
	defer ResetMockResponseQueue()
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
