package core

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestNewKeeperFolderMetadataRequiresOneJSONObject(t *testing.T) {
	const folderUID = "sampleFolderUID"
	const data = `{"name":"Sample folder","color":"blue","number":9007199254740993}`
	key := bytes.Repeat([]byte{1}, Aes256KeySize)
	for _, cipher := range []struct {
		name    string
		parent  string
		useGcm  bool
		encrypt func([]byte, []byte) ([]byte, error)
	}{
		{"CBC root", "", false, EncryptAesCbc},
		{"GCM subfolder", "parentFolderUID", true, EncryptAesGcm},
	} {
		t.Run(cipher.name, func(t *testing.T) {
			newFolder := func(t *testing.T, raw string) (*KeeperFolder, map[string]interface{}) {
				t.Helper()
				encrypted, err := cipher.encrypt([]byte(raw), key)
				if err != nil {
					t.Fatal(err)
				}
				return newKeeperFolder(map[string]interface{}{
					"folderUid": folderUID,
					"parent":    cipher.parent,
					"data":      BytesToUrlSafeStr(encrypted),
				}, key, cipher.useGcm)
			}
			t.Run("JSON whitespace", func(t *testing.T) {
				folder, metadata := newFolder(t, " \t"+data+"\n\r\t ")
				if folder == nil || folder.Name != "Sample folder" {
					t.Fatal("the folder name did not read correctly")
				}
				if metadata["color"] != "blue" || metadata["number"] != json.Number("9007199254740993") {
					t.Fatal("the folder data changed")
				}
			})
			t.Run("empty object", func(t *testing.T) {
				folder, metadata := newFolder(t, "{}")
				if folder == nil || metadata == nil || len(metadata) != 0 {
					t.Fatal("the empty object did not read correctly")
				}
			})
			for _, invalid := range []struct {
				name string
				raw  string
			}{
				{"trailing text", data + " sample suffix"},
				{"second object", data + ` {"name":"Sample suffix"}`},
				{"trailing zero byte", data + "\x00"},
				{"non-JSON whitespace", data + "\u00a0"},
				{"null", "null"},
			} {
				t.Run(invalid.name, func(t *testing.T) {
					log := captureLog(t)
					if folder, _ := newFolder(t, invalid.raw); folder != nil {
						t.Fatal("expected the SDK to skip the folder")
					}
					text := log.String()
					if !strings.Contains(text, folderUID) {
						t.Error("expected the log to include the folder UID")
					}
					if strings.Contains(text, "Sample folder") || strings.Contains(strings.ToLower(text), "sample suffix") {
						t.Error("the log includes decrypted folder data")
					}
				})
			}
		})
	}
}
