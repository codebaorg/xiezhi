package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"xiezhi/internal/safeio"
)

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestParseManifestStrictCrossPlatform(t *testing.T) {
	validPath := "/opt/xzhi/bin/xzhi"
	if runtime.GOOS == "windows" {
		validPath = `C:\\opt\\xzhi\\bin\\xzhi.exe`
	}
	validSHA := strings.Repeat("a", 64)

	okJSON := `{"schema_version":1,"tools":{"xzhi":{"version":"0.3.0","path":"` + validPath + `","sha256":"` + validSHA + `"}}}`
	m, err := ParseManifest(strings.NewReader(okJSON))
	if err != nil {
		t.Fatalf("expected valid manifest, got error: %v", err)
	}
	if m.SchemaVersion != 1 || m.Tools["xzhi"].SHA256 != validSHA {
		t.Fatalf("unexpected parsed manifest: %+v", m)
	}

	cases := []struct {
		name string
		raw  string
	}{
		{"duplicate_key", `{"schema_version":1,"schema_version":1,"tools":{"xzhi":{"version":"1","path":"` + validPath + `","sha256":"` + validSHA + `"}}}`},
		{"unknown_field", `{"schema_version":1,"unknown":true,"tools":{"xzhi":{"version":"1","path":"` + validPath + `","sha256":"` + validSHA + `"}}}`},
		{"trailing_token", okJSON + ` {}`},
		{"bad_schema_version", `{"schema_version":2,"tools":{"xzhi":{"version":"1","path":"` + validPath + `","sha256":"` + validSHA + `"}}}`},
		{"relative_path", `{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"bin/xzhi","sha256":"` + validSHA + `"}}}`},
		{"uppercase_sha256", `{"schema_version":1,"tools":{"xzhi":{"version":"1","path":"` + validPath + `","sha256":"` + strings.Repeat("A", 64) + `"}}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseManifest(strings.NewReader(tc.raw)); err == nil {
				t.Fatalf("%s: expected error, got nil", tc.name)
			}
		})
	}
}

func TestVerifyToolAndJRE21JavaPathCrossPlatform(t *testing.T) {
	dir := t.TempDir()
	jarPath := filepath.Join(dir, "spotless-cli.jar")
	data := []byte("jar-payload-bytes")
	if err := os.WriteFile(jarPath, data, 0o644); err != nil {
		t.Fatal(err)
	}
	good := ToolEntry{Version: "1.0.0", Path: jarPath, SHA256: sha256Hex(data)}
	if err := VerifyTool(good); err != nil {
		t.Fatalf("VerifyTool(good): %v", err)
	}

	tampered := good
	tampered.SHA256 = strings.Repeat("0", 64)
	if err := VerifyTool(tampered); !errors.Is(err, ErrToolDigestMismatch) {
		t.Fatalf("expected ErrToolDigestMismatch, got %v", err)
	}

	missing := good
	missing.Path = filepath.Join(dir, "missing.jar")
	if err := VerifyTool(missing); !errors.Is(err, ErrToolNotFound) {
		t.Fatalf("expected ErrToolNotFound, got %v", err)
	}

	jreHome := filepath.Join(dir, "jre-21")
	gotJava := JRE21JavaPath(jreHome)
	wantJava := filepath.Join(jreHome, "bin", safeio.ExeName("java"))
	if gotJava != wantJava {
		t.Fatalf("JRE21JavaPath got %q want %q", gotJava, wantJava)
	}
}
