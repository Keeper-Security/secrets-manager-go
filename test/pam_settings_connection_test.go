package test

import (
	"encoding/json"
	"testing"

	ksm "github.com/keeper-security/secrets-manager-go/core"
)

// pamSettings.connection.dbConnectionMethod is set on pamDatabase records. The
// strict decoder rejects a key the struct does not declare, and the lenient one
// drops it, so a missing field turns a read-modify-write into silent data loss.
func TestPamSettingsConnectionKeepsDbConnectionMethod(t *testing.T) {
	const recordJson = `{
		"type": "pamDatabase",
		"title": "KSM-1076 pamDatabase",
		"fields": [{
			"type": "pamSettings",
			"value": [{
				"connection": [{
					"protocol": "mysql",
					"dbConnectionMethod": "direct"
				}]
			}]
		}]
	}`

	rc, err := ksm.NewRecordCreateFromJsonDecoder(recordJson, true)
	if err != nil {
		t.Fatalf("strict decode of a pamDatabase record with dbConnectionMethod failed: %v", err)
	}

	out, err := json.Marshal(rc)
	if err != nil {
		t.Fatalf("marshal failed: %v", err)
	}

	var back struct {
		Fields []struct {
			Value []struct {
				Connection []map[string]interface{} `json:"connection"`
			} `json:"value"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(out, &back); err != nil {
		t.Fatalf("unmarshal of serialized record failed: %v", err)
	}
	if len(back.Fields) != 1 || len(back.Fields[0].Value) != 1 || len(back.Fields[0].Value[0].Connection) != 1 {
		t.Fatalf("pamSettings connection missing after round trip: %s", out)
	}
	conn := back.Fields[0].Value[0].Connection[0]
	if got := conn["dbConnectionMethod"]; got != "direct" {
		t.Errorf("dbConnectionMethod = %v after round trip, want direct (connection: %v)", got, conn)
	}
	if got := conn["protocol"]; got != "mysql" {
		t.Errorf("protocol = %v after round trip, want mysql", got)
	}
}
