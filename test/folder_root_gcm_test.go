package test

import (
	"bytes"
	"os"
	"strings"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
	klog "github.com/keeper-security/secrets-manager-go/core/logger"
)

func rootFolderMap(uid string, data []byte) map[string]interface{} {
	return map[string]interface{}{"folderUid": uid, "data": ksm.BytesToUrlSafeStr(data)}
}

func padZeros(b []byte, size int) []byte {
	return append(append([]byte{}, b...), make([]byte, size-len(b))...)
}

// gcmEndingInZeros seals plain until the ciphertext ends in the requested number of zero bytes.
// EncryptAesGcm picks a random nonce, so each attempt gives a new tag.
func gcmEndingInZeros(t *testing.T, plain, key []byte, zeros int) []byte {
	t.Helper()
	want := make([]byte, zeros)
	for i := 0; i < 5000000; i++ {
		enc, err := ksm.EncryptAesGcm(plain, key)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.HasSuffix(enc, want) && (len(enc) == zeros || enc[len(enc)-zeros-1] != 0) {
			return enc
		}
	}
	t.Fatalf("no GCM value ending in %d zero bytes found", zeros)
	return nil
}

func captureFolderLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	buf := &bytes.Buffer{}
	klog.SetOutput(buf)
	t.Cleanup(func() { klog.SetOutput(os.Stdout) })
	return buf
}

// AC1, AC2, AC6: a root whose name is AES-GCM reads with UseGcm true, with or without the zero
// padding. The 256-byte case has a length that is a multiple of the AES block size, so a reader
// that picked the cipher from the data length would take it for CBC.
func TestRootFolderGcmName(t *testing.T) {
	key, _ := ksm.GetRandomBytes(32)
	enc, err := ksm.EncryptAesGcm([]byte(`{"name":"nsf root"}`), key)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{
		"unpadded":   enc,
		"padded 255": padZeros(enc, 255),
		"padded 256": padZeros(enc, 256),
	} {
		t.Run(name, func(t *testing.T) {
			folder := ksm.NewKeeperFolder(rootFolderMap("rootUid", data), key, false)
			if folder == nil {
				t.Fatal("expected a folder, got nil")
			}
			if folder.Name != "nsf root" || !folder.UseGcm {
				t.Errorf("got Name=%q UseGcm=%v, want %q and true", folder.Name, folder.UseGcm, "nsf root")
			}
		})
	}
}

// AC3: a GCM tag that ends in one or two zero bytes loses them to the trailing-zero trim, so the
// reader must add them back. Each case is also checked with the 255-byte padding.
func TestRootFolderGcmTagEndsInZero(t *testing.T) {
	key, _ := ksm.GetRandomBytes(32)
	for _, zeros := range []int{1, 2} {
		enc := gcmEndingInZeros(t, []byte(`{"name":"tag zero"}`), key, zeros)
		for name, data := range map[string][]byte{"unpadded": enc, "padded 255": padZeros(enc, 255)} {
			t.Run(strings.Repeat("0", zeros)+" "+name, func(t *testing.T) {
				folder := ksm.NewKeeperFolder(rootFolderMap("rootUid", data), key, false)
				if folder == nil {
					t.Fatal("expected a folder, got nil")
				}
				if folder.Name != "tag zero" || !folder.UseGcm {
					t.Errorf("got Name=%q UseGcm=%v, want %q and true", folder.Name, folder.UseGcm, "tag zero")
				}
			})
		}
	}
}

// AC4, AC9: a CBC root reads with UseGcm false, including a ciphertext that ends in a zero byte.
// Both cases pass before the fix. They guard the fix itself: a reader that trims zero bytes before
// the CBC fallback corrupts the second one.
func TestRootFolderCbcName(t *testing.T) {
	key, _ := ksm.GetRandomBytes(32)
	plain := []byte(`{"name":"classic root"}`)
	var enc0 []byte
	for i := 0; i < 100000 && enc0 == nil; i++ {
		enc, err := ksm.EncryptAesCbc(plain, key)
		if err != nil {
			t.Fatal(err)
		}
		if enc[len(enc)-1] == 0 {
			enc0 = enc
		}
	}
	if enc0 == nil {
		t.Fatal("no CBC value ending in a zero byte found")
	}
	enc, err := ksm.EncryptAesCbc(plain, key)
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string][]byte{"plain ciphertext": enc, "ends in zero byte": enc0} {
		t.Run(name, func(t *testing.T) {
			folder := ksm.NewKeeperFolder(rootFolderMap("rootUid", data), key, false)
			if folder == nil {
				t.Fatal("expected a folder, got nil")
			}
			if folder.Name != "classic root" || folder.UseGcm {
				t.Errorf("got Name=%q UseGcm=%v, want %q and false", folder.Name, folder.UseGcm, "classic root")
			}
		})
	}
}

// AC5, AC10, AC7: data that is neither GCM nor CBC is skipped without a panic, and the log holds
// the UID only. The lengths that are not a multiple of the AES block size panic in the CBC reader
// before the fix.
func TestRootFolderUnreadableDataIsSkipped(t *testing.T) {
	key, _ := ksm.GetRandomBytes(32)
	for name, size := range map[string]int{
		"1 byte": 1, "12 bytes": 12, "20 bytes": 20, "27 bytes": 27,
		"64 bytes": 64, "255 bytes": 255,
	} {
		t.Run(name, func(t *testing.T) {
			buf := captureFolderLog(t)
			data, _ := ksm.GetRandomBytes(size)
			if folder := ksm.NewKeeperFolder(rootFolderMap("rootUid", data), key, false); folder != nil {
				t.Errorf("expected nil, got folder with Name=%q", folder.Name)
			}
			if strings.Contains(buf.String(), ksm.BytesToUrlSafeStr(key)) || strings.Contains(buf.String(), ksm.BytesToUrlSafeStr(data)) {
				t.Errorf("log holds key or data: %q", buf.String())
			}
		})
	}
}

// AC8, AC7: data that authenticates with GCM but is not JSON gives an empty name and UseGcm true.
// The root is not skipped, and the log does not hold the decrypted text.
func TestRootFolderGcmNotJson(t *testing.T) {
	key, _ := ksm.GetRandomBytes(32)
	buf := captureFolderLog(t)
	enc, err := ksm.EncryptAesGcm([]byte("secret-not-json"), key)
	if err != nil {
		t.Fatal(err)
	}
	folder := ksm.NewKeeperFolder(rootFolderMap("rootUid", padZeros(enc, 255)), key, false)
	if folder == nil {
		t.Fatal("expected a folder, got nil")
	}
	if folder.Name != "" || !folder.UseGcm {
		t.Errorf("got Name=%q UseGcm=%v, want empty name and true", folder.Name, folder.UseGcm)
	}
	if strings.Contains(buf.String(), "secret-not-json") {
		t.Errorf("log holds the decrypted text: %q", buf.String())
	}
}
