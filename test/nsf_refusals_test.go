package test

// The SDK does not create a folder in an NSF (Keeper Drive) folder and does not rename an NSF
// folder. It refuses before any request, and the error text has no UID, name or key.

import (
	"strings"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

const (
	createFolderRefused = "Unable to create folder - the SDK cannot create a folder in an NSF (Keeper Drive) folder."
	updateFolderRefused = "Unable to update folder - the SDK cannot update an NSF (Keeper Drive) folder."
)

// newRefusalSM returns a client whose transport counts every request.
func newRefusalSM(t *testing.T) (*ksm.SecretsManager, *requestCapture) {
	t.Helper()
	sm, server, _ := newDriveSM(t, func(f *foldersFixture) []interface{} { return nil })
	capture := &requestCapture{inner: server}
	(*Ctx).Transport = capture
	return sm, capture
}

func requireRefusal(t *testing.T, err error, want, uid string, capture *requestCapture) {
	t.Helper()
	if err == nil || err.Error() != want {
		t.Errorf("want error %q, got %v", want, err)
	}
	if err != nil && strings.Contains(err.Error(), uid) {
		t.Error("the error text must not contain the folder UID")
	}
	if len(capture.bodies) != 0 {
		t.Errorf("want no request, got %d", len(capture.bodies))
	}
}

func TestCreateFolderInNsfFolderIsRefused(t *testing.T) {
	sm, capture := newRefusalSM(t)
	uid, _ := GetRandomUid()
	key, _ := ksm.GetRandomBytes(32)
	folders := []*ksm.KeeperFolder{{FolderUid: uid, FolderKey: key, UseGcm: true, IsDrive: true}}
	_, err := sm.CreateFolder(ksm.CreateOptions{FolderUid: uid}, "new folder", folders)
	requireRefusal(t, err, createFolderRefused, uid, capture)
}

// The subfolder is the parent when it is set, so an NSF subfolder refuses the create even when
// the shared folder is classic.
func TestCreateFolderInNsfSubfolderIsRefused(t *testing.T) {
	sm, capture := newRefusalSM(t)
	sharedUid, _ := GetRandomUid()
	nsfUid, _ := GetRandomUid()
	key, _ := ksm.GetRandomBytes(32)
	folders := []*ksm.KeeperFolder{
		{FolderUid: sharedUid, FolderKey: key},
		{FolderUid: nsfUid, FolderKey: key, UseGcm: true, IsDrive: true},
	}
	_, err := sm.CreateFolder(ksm.CreateOptions{FolderUid: sharedUid, SubFolderUid: nsfUid}, "new folder", folders)
	requireRefusal(t, err, createFolderRefused, nsfUid, capture)
}

// The refusal comes before the check for complete folder data, so a folder with no data is still
// refused as NSF and not reported as incomplete.
func TestUpdateFolderOfNsfFolderIsRefused(t *testing.T) {
	sm, capture := newRefusalSM(t)
	uid, _ := GetRandomUid()
	key, _ := ksm.GetRandomBytes(32)
	folders := []*ksm.KeeperFolder{{FolderUid: uid, FolderKey: key, UseGcm: true, IsDrive: true}}
	err := sm.UpdateFolder(uid, "new name", folders)
	requireRefusal(t, err, updateFolderRefused, uid, capture)
}
