package main

import (
	"bytes"
	"testing"
)

func TestOperationsRequireImplementationOrConfiguration(t *testing.T) {
	for _, command := range []string{"web", "authz", "migrate", "init", "doctor", "admin", "backup"} {
		t.Run(command, func(t *testing.T) {
			var out, diagnostic bytes.Buffer
			if status := run([]string{command}, &out, &diagnostic); status == 0 || out.Len() != 0 || diagnostic.Len() == 0 {
				t.Fatalf("unexpected command result: status=%d stdout=%q stderr=%q", status, out.String(), diagnostic.String())
			}
		})
	}
}

func TestVersionReportsBuildStamp(t *testing.T) {
	defer func(v, r string) { version, revision = v, r }(version, revision)
	for _, tc := range []struct{ version, revision, want string }{
		{"dev", "", "nethub dev\n"},
		{"2026.49", "63a7fca", "nethub 2026.49 (63a7fca)\n"},
	} {
		version, revision = tc.version, tc.revision
		var out, diagnostic bytes.Buffer
		if status := run([]string{"version"}, &out, &diagnostic); status != 0 || out.String() != tc.want || diagnostic.Len() != 0 {
			t.Fatalf("version: status=%d stdout=%q stderr=%q", status, out.String(), diagnostic.String())
		}
	}
}
