//go:build unix

package newcmd

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"xiezhi/internal/verdict"
)

func TestExternalTemplateSecurityChecks(t *testing.T) {
	base := t.TempDir()

	// Valid external template with whitelisted placeholders.
	goodTmpl := filepath.Join(base, "good-tmpl")
	_ = os.MkdirAll(goodTmpl, 0o755)
	_ = os.WriteFile(filepath.Join(goodTmpl, "template.json"), []byte(`{"template_id":"custom-svc","template_version":"1.2.3"}`), 0o644)
	_ = os.WriteFile(filepath.Join(goodTmpl, "README.md"), []byte("# {{PROJECT_NAME}} ({{GROUP_ID}}:{{ARTIFACT_ID}})\nJava {{JAVA_VERSION}}\n"), 0o644)
	outGood := filepath.Join(base, "out-good")
	res := Run(context.Background(), Options{
		Template: goodTmpl,
		OutDir:   outGood,
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusPass || res.TemplateID != "custom-svc" || res.TemplateVersion != "1.2.3" {
		t.Fatalf("valid external template failed: %+v", res)
	}
	rb, _ := os.ReadFile(filepath.Join(outGood, "README.md"))
	if !strings.Contains(string(rb), "# svc-a (com.example.svc:svc-a)") {
		t.Fatalf("unexpected rendered README: %s", string(rb))
	}

	// Template injection via unknown placeholder.
	injTmpl := filepath.Join(base, "inj-tmpl")
	_ = os.MkdirAll(injTmpl, 0o755)
	_ = os.WriteFile(filepath.Join(injTmpl, "bad.txt"), []byte("secret={{.Env.HOME}}"), 0o644)
	res = Run(context.Background(), Options{
		Template: injTmpl,
		OutDir:   filepath.Join(base, "out-inj"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_injection_rejected" {
		t.Fatalf("expected template_injection_rejected, got %+v", res)
	}

	// Unmatched placeholder braces.
	unmatchedTmpl := filepath.Join(base, "unmatched-tmpl")
	_ = os.MkdirAll(unmatchedTmpl, 0o755)
	_ = os.WriteFile(filepath.Join(unmatchedTmpl, "bad.txt"), []byte("hello {{PROJECT_NAME"), 0o644)
	res = Run(context.Background(), Options{
		Template: unmatchedTmpl,
		OutDir:   filepath.Join(base, "out-unmatched"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_injection_rejected" {
		t.Fatalf("expected template_injection_rejected on unmatched braces, got %+v", res)
	}

	// Symlink inside external template rejected.
	symTmpl := filepath.Join(base, "sym-tmpl")
	_ = os.MkdirAll(symTmpl, 0o755)
	_ = os.Symlink("/etc/hosts", filepath.Join(symTmpl, "link.txt"))
	res = Run(context.Background(), Options{
		Template: symTmpl,
		OutDir:   filepath.Join(base, "out-sym"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_symlink_forbidden" {
		t.Fatalf("expected template_symlink_forbidden, got %+v", res)
	}

	// FIFO inside external template rejected.
	fifoTmpl := filepath.Join(base, "fifo-tmpl")
	_ = os.MkdirAll(fifoTmpl, 0o755)
	if err := syscall.Mkfifo(filepath.Join(fifoTmpl, "pipe"), 0o644); err == nil {
		res = Run(context.Background(), Options{
			Template: fifoTmpl,
			OutDir:   filepath.Join(base, "out-fifo"),
			Name:     "svc-a",
			GroupID:  "com.example.svc",
			Apply:    true,
		})
		if res.Status != verdict.StatusError || res.Reason != "template_non_regular_file_forbidden" {
			t.Fatalf("expected template_non_regular_file_forbidden, got %+v", res)
		}
	}

	// Oversized file inside external template rejected.
	bigTmpl := filepath.Join(base, "big-tmpl")
	_ = os.MkdirAll(bigTmpl, 0o755)
	_ = os.WriteFile(filepath.Join(bigTmpl, "big.txt"), make([]byte, MaxTemplateFileBytes+1), 0o644)
	res = Run(context.Background(), Options{
		Template: bigTmpl,
		OutDir:   filepath.Join(base, "out-big"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_file_too_large" {
		t.Fatalf("expected template_file_too_large, got %+v", res)
	}

	// Symlink template root rejected.
	symRoot := filepath.Join(base, "sym-root")
	_ = os.Symlink(goodTmpl, symRoot)
	res = Run(context.Background(), Options{
		Template: symRoot,
		OutDir:   filepath.Join(base, "out-symroot"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_symlink_forbidden" {
		t.Fatalf("expected template_symlink_forbidden on root, got %+v", res)
	}

	// P0-1 / P2-2: Ancestor symlink for external template rejected.
	tmplBox := filepath.Join(base, "tmpl-box")
	tmplReal := filepath.Join(tmplBox, "real")
	tmplSub := filepath.Join(tmplBox, "outside", "my-tmpl")
	_ = os.MkdirAll(tmplReal, 0o755)
	_ = os.MkdirAll(tmplSub, 0o755)
	_ = os.WriteFile(filepath.Join(tmplSub, "README.md"), []byte("# {{PROJECT_NAME}}\n"), 0o644)
	_ = os.Symlink(filepath.Join(tmplBox, "outside"), filepath.Join(tmplReal, "link"))
	res = Run(context.Background(), Options{
		Template: filepath.Join(tmplReal, "link", "my-tmpl"),
		OutDir:   filepath.Join(base, "out-tmpl-ancestor"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_symlink_forbidden" {
		t.Fatalf("expected template_symlink_forbidden on ancestor symlink, got %+v", res)
	}

	// P2-2: MaxTemplateDirs limit enforced.
	dirsTmpl := filepath.Join(base, "dirs-tmpl")
	_ = os.MkdirAll(dirsTmpl, 0o755)
	_ = os.WriteFile(filepath.Join(dirsTmpl, "README.md"), []byte("# {{PROJECT_NAME}}\n"), 0o644)
	for i := 0; i < MaxTemplateDirs+1; i++ {
		_ = os.MkdirAll(filepath.Join(dirsTmpl, "d"+strings.Repeat("0", 3-len(itoa(i)))+itoa(i)), 0o755)
	}
	res = Run(context.Background(), Options{
		Template: dirsTmpl,
		OutDir:   filepath.Join(base, "out-dirs"),
		Name:     "svc-a",
		GroupID:  "com.example.svc",
		Apply:    true,
	})
	if res.Status != verdict.StatusError || res.Reason != "template_too_many_dirs" {
		t.Fatalf("expected template_too_many_dirs, got %+v", res)
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [16]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
