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
			folder, metadata := newKeeperFolder(folderMap, key, false)
			if folder == nil || folder.FolderUid != folderUID || !folder.UseGcm {
				t.Fatal("expected a GCM root folder")
			}
			if tc.wantMetadata {
				if folder.Name != "Sample folder" {
					t.Fatal("the folder name did not read correctly")
				}
				if metadata["color"] != "blue" || metadata["number"] != json.Number("9007199254740993") {
					t.Fatal("the folder data changed")
				}
			} else if folder.Name != "" || metadata != nil {
				t.Fatal("expected the SDK to keep the folder without a name or data")
			}
			explicitFolder, explicitMetadata := newKeeperFolder(folderMap, key, true)
			if tc.wantMetadata {
				if !reflect.DeepEqual(explicitFolder, folder) || !reflect.DeepEqual(explicitMetadata, metadata) {
					t.Fatal("the folder data changed when the caller selected GCM")
				}
			} else if explicitFolder != nil {
				t.Fatal("expected the SDK to skip unreadable folder data when the caller selected GCM")
			}
		})
	}
}

func TestNewKeeperFolderExplicitGCMDoesNotReadCBC(t *testing.T) {
	key := bytes.Repeat([]byte{1}, Aes256KeySize)
	encrypted, err := EncryptAesCbc([]byte(`{"name":"Classic folder"}`), key)
	if err != nil {
		t.Fatal(err)
	}
	folderMap := map[string]interface{}{
		"folderUid": "sampleFolderUID",
		"data":      BytesToUrlSafeStr(encrypted),
	}
	if folder := NewKeeperFolder(folderMap, key, false); folder == nil || folder.UseGcm {
		t.Fatal("expected automatic detection to read the CBC folder")
	}
	if folder := NewKeeperFolder(folderMap, key, true); folder != nil {
		t.Fatal("expected explicit GCM selection to skip the CBC folder")
	}
}
