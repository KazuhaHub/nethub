package store

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"testing"
)

// releasedMigrations freezes every migration that has been applied to a
// deployed database. goose records only the version number, so editing a
// released file silently diverges fresh installs from upgraded ones. A new
// migration gets its entry in the change that adds it; once that change is on
// main the entry is frozen. To alter the schema later, add a new migration.
var releasedMigrations = map[string]string{
	"00001_core.sql":                          "65a15ae737f4dd3ca412c8626cdb1f5ae15926f42c3bc6e8ca38dcd762b4d656",
	"00002_scoped_operations.sql":             "ba35299c88328609a1568e3ac7e451e0107b4447ae81097e32b5d98aaf06702b",
	"00003_platform_identifiers.sql":          "44f9305c7d0d921e0a57a4c76402e1c087e4d23a713f210291eaf4da4ad2d483",
	"00004_enrollment_locks.sql":              "77be285e60c4c9b532b7c9b5e28529094bcdd5a95aeb9eb631127b07f118156a",
	"00005_device_lifecycle.sql":              "56a936af916871617fbee010184a6e6a4252ca233e3f7e57fc12276fe1906d29",
	"00006_gui_key_binding.sql":               "d32aba4dd5e1bee10e3b7f49314b5e1bec560080bf7f1545a281ba5ac4db2031",
	"00007_gui_certificate_requests.sql":      "c67d79bc0bc97418a25f71fdbeb2dbc56dc60e8a09baa98c6b870e2e3c31dc6b",
	"00008_gui_certificate_jobs.sql":          "1e99b62393bfb70630317f805af30b6de579142c5512a72e13587bf28dd702d3",
	"00009_gui_certificate_progress.sql":      "df4cb63dca2271e1298072ce730dfbfd6d6e862ec36b49a4c979c8045b74af87",
	"00010_gui_certificate_generations.sql":   "e444faeb2aa81edbe833028290bfd479864439a48ef7113fd97af402dce10ee4",
	"00011_gui_certificate_delivery.sql":      "bde1dd2b2c118beb0f3d10d4b0cb6969c32a88ecbb0a6e5413f3506d78e41e9f",
	"00012_gui_certificate_applications.sql":  "81092625726bcb114f879cd5801800bd9fce3184ba9154156510398a56e46667",
	"00013_gui_certificate_renewals.sql":      "76baaa759166cd17a516d610f8acbee07b9722328a92ee833adc55b13fae09f9",
	"00014_relay_trust_history.sql":           "fe8f07f13a0bbbe69c956a0d2e74b44c46a133f387a1dad80b1c50fa9c0fccd0",
	"00015_relay_authority_switches.sql":      "1093d7e2332a577b9c863036c72bce9f4d051609bb9d933e48e2ad7463bf1cf6",
	"00016_relay_authority_cancellations.sql": "f3fbee3ab9582b1c85b2b82cf6d112ef24aa26fb333be5e80550083cf429e2e2",
	"00017_device_source_access.sql":          "7b6ede3660b0a1180d8a12eccd93d8df7b160248b00341bffac5917648e89318",
	"00018_console_certificate_status.sql":    "e4e22eb7ae8ca24fcba9eb51a7b55b9b7dc71597ffb5034e3a8acfbd03694763",
	"00019_revocation_snapshot_index.sql":     "fdbbc08e5b433286687135c359f05cdae0e49bb1a48d45aa9f958248e853fc55",
	"00020_revoked_disconnect_requests.sql":   "1d42edfa9ab8cec4e2954497dd239b0fa848d2f3fa5dc6781ccd42b4726408da",
	"00021_relay_anomaly_incidents.sql":       "161b1597fa5ab77c3f6104fb0442fd986f1c7eb25708d806524d4a8a11fcbf99",
	"00022_provider_lifecycle.sql":            "07ccfc2c4efdc89ec7b6037ac56552e51801861261492ecd76bfeb80c859d9d7",
	"00023_oidc_flows.sql":                    "076654d4f4d707eed2dbcd6c5f22e17438583a4c09fc4b5a54cd87229793ff6d",
	"00024_saml_replays.sql":                  "c4ce2a532f6427039f3e546b9de58390c4bf8259768360bc818d701c0bd7f963",
	"00025_saml_flows.sql":                    "f9e47687aba572d39def79ec38eeea8505b00ac97b116cabc28b5ef06ba25351",
	"00026_audit_hash_encoding.sql":           "b76300419d71ae7a5d052bf3b7e0ab53a4579d3f3d85b6f5218e576d4b3ca032",
	"00027_relay_traffic.sql":                 "b0d8272f8cf22bf88ae92d74a8cc470a94a015febb0c641d91219c072b2656bc",
	"00028_traffic_warnings.sql":              "b64b58b9fe20eda222dc932669a771bd537d8fc51b63507b6fe8462f7cecef49",
	"00029_device_rotations.sql":              "a65dff9816179810be330546ae8aa9c9439399d37674eecf2eb1dfa174051c24",
	"00030_console_audit_indexes.sql":         "92bfbf7df1ea87460ccd77772059560f0b47602b8a128cae860acf6571e68005",
	"00031_reconcile_audit.sql":               "6beb1c90caa7bb66f986ae41b9fc1880383530bf40435bb8ad568f6fdfb2e65d",
	"00032_retry_unstarted_gui_issuance.sql":  "72657399ef1b0fba815a3f5cb34ce56e6a568294550870056481355ede928aaa",
}

func TestReleasedMigrationsAreFrozen(t *testing.T) {
	names, err := fs.Glob(migrationFiles, "migrations/*.sql")
	if err != nil {
		t.Fatal(err)
	}
	embedded := make(map[string]bool, len(names))
	for _, name := range names {
		base := name[len("migrations/"):]
		embedded[base] = true
		want, released := releasedMigrations[base]
		if !released {
			t.Errorf("%s is not frozen: append its SHA-256 to releasedMigrations", base)
			continue
		}
		data, err := fs.ReadFile(migrationFiles, name)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		if got := hex.EncodeToString(sum[:]); got != want {
			t.Errorf("released migration %s changed (sha256 %s, frozen %s): add a new migration instead", base, got, want)
		}
	}
	for base := range releasedMigrations {
		if !embedded[base] {
			t.Errorf("released migration %s was removed", base)
		}
	}
}
