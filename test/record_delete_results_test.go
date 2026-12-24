package test

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

func TestDeleteSecretsKeepsFailureForRepeatedRecord(t *testing.T) {
	recordUid := ksm.GenerateUid()
	successUid := ksm.GenerateUid()
	missingUid := ksm.GenerateUid()
	for _, successFirst := range []bool{false, true} {
		name := "failure first"
		if successFirst {
			name = "success first"
		}
		t.Run(name, func(t *testing.T) {
			sm, _, _ := newDriveSM(t, func(*foldersFixture) []interface{} { return nil })
			rows := []map[string]string{
				{"recordUid": recordUid, "folderUid": ksm.GenerateUid(), "responseCode": "access_denied", "errorMessage": "Record not deleted"},
				{"recordUid": recordUid, "folderUid": ksm.GenerateUid(), "responseCode": "ok"},
				{"recordUid": successUid, "folderUid": ksm.GenerateUid(), "responseCode": "ok"},
			}
			if successFirst {
				rows[0], rows[1] = rows[1], rows[0]
			}
			body, err := json.Marshal(map[string]interface{}{"records": rows})
			if err != nil {
				t.Fatal(err)
			}
			(*Ctx).Transport = recordLookupTransport(func(req *http.Request) (*http.Response, error) {
				if !strings.HasSuffix(req.URL.Path, "/delete_secret") {
					t.Fatalf("Unexpected endpoint %s.", req.URL.Path)
				}
				data, err := ksm.EncryptAesGcm(body, (*Ctx).TransmissionKey.Key)
				if err != nil {
					return nil, err
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(data)), Request: req}, nil
			})
			statuses, err := sm.DeleteSecrets([]string{recordUid, successUid, missingUid})
			if err != nil {
				t.Fatal(err)
			}
			if len(statuses) != 2 || statuses[recordUid] != "access_denied: Record not deleted" || statuses[successUid] != "ok" {
				t.Errorf("Unexpected delete results: %v.", statuses)
			}
		})
	}
}
