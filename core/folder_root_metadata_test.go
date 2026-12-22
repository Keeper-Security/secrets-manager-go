package core

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestNewKeeperFolderPaddedGCMRootMetadata(t *testing.T) {
	const folderUID = "sampleFolderUID"
	const metadata = `{"name":"Sample folder","color":"blue","number":9007199254740993}`
	key := bytes.Repeat([]byte{1}, Aes256KeySize)
	for _, tc := range []struct {
		name         string
		raw          string
		padPlaintext bool
		wantMetadata bool
	}{
		{"ciphertext padding", metadata, false, true},
		{"plaintext padding", metadata, true, true},
		{"plaintext padding after JSON whitespace", metadata + " \r\n", true, true},
		{"no object", "unreadable metadata", true, false},
		{"null", "null", true, false},
		{"second object", metadata + " {}", true, false},
		{"trailing text", metadata + " sample suffix", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pad := func(raw []byte) []byte {
				padded := make([]byte, 255)
				copy(padded, raw)
				return padded
			}
			raw := []byte(tc.raw)
			if tc.padPlaintext {
				raw = pad(raw)
			}
			encrypted, err := EncryptAesGcm(raw, key)
			if err != nil {
				t.Fatal(err)
			}
			if !tc.padPlaintext {
				encrypted = pad(encrypted)
			}
			folderMap := map[string]interface{}{
				"folderUid": folderUID,
				"data":      BytesToUrlSafeStr(encrypted),
			}
			folder := NewKeeperFolder(folderMap, key, false)
			if folder == nil || folder.FolderUid != folderUID || !folder.UseGcm {
				t.Fatal("expected a GCM root folder")
			}
			if tc.wantMetadata {
				if folder.Name != "Sample folder" {
					t.Fatal("the folder name did not read correctly")
				}
				if folder.Data["color"] != "blue" || folder.Data["number"] != json.Number("9007199254740993") {
					t.Fatal("the folder data changed")
				}
			} else if folder.Name != "" || folder.Data != nil {
				t.Fatal("expected the SDK to keep the folder without a name or data")
			}
			if tc.padPlaintext {
				explicitFolder := NewKeeperFolder(folderMap, key, true)
				if tc.wantMetadata {
					if !reflect.DeepEqual(explicitFolder, folder) {
						t.Fatal("the folder data changed when the caller selected GCM")
					}
				} else if explicitFolder != nil {
					t.Fatal("expected the SDK to skip unreadable folder data when the caller selected GCM")
				}
			}
		})
	}
}
