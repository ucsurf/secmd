package cli

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func copyFixture(t *testing.T, name string) string {
	t.Helper()
	dir := t.TempDir()
	src := td(name)
	err := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		dst := filepath.Join(dir, rel)
		if info.IsDir() {
			return os.MkdirAll(dst, 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestFixWritesTemplateWhenMissing(t *testing.T) {
	dir := copyFixture(t, "missing")
	code, _, errOut := run("--fix", "--repo", "acme/widget", dir)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	b, err := os.ReadFile(filepath.Join(dir, "SECURITY.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "https://github.com/acme/widget/security/advisories/new") {
		t.Errorf("written template lacks the repo link:\n%s", b)
	}
	if code, out, _ := run("--strict", dir); code != 0 {
		t.Errorf("generated template fails --strict:\n%s", out)
	}
}

func TestFixDryRunWritesNothing(t *testing.T) {
	for _, flag := range []string{"--dry-run", "--stdout"} {
		dir := copyFixture(t, "missing")
		code, out, _ := run("--fix", flag, "--repo", "acme/widget", dir)
		if code != 0 || !strings.HasPrefix(out, "# Security Policy") {
			t.Errorf("%s: exit %d, stdout:\n%s", flag, code, out)
		}
		if _, err := os.Stat(filepath.Join(dir, "SECURITY.md")); !os.IsNotExist(err) {
			t.Errorf("%s wrote a file", flag)
		}
	}
}

func TestFixPlaceholderTemplateExitsOne(t *testing.T) {
	dir := t.TempDir() // not a git checkout with a GitHub origin, unless TMPDIR is
	if _, err := exec.Command("git", "-C", dir, "rev-parse", "--git-dir").Output(); err == nil {
		t.Skip("temp dir is inside a git repository")
	}
	code, out, errOut := run("--fix", "--dry-run", dir)
	if code != 1 {
		t.Fatalf("exit %d, want 1\n%s%s", code, out, errOut)
	}
	if !strings.Contains(errOut, "SM002") || strings.Contains(out, "security/advisories/new") {
		t.Errorf("expected a placeholder channel and SM002:\n%s%s", out, errOut)
	}
	code, _, _ = run("--fix", "--dry-run", "--contact-email", "security@example.com", dir)
	if code != 1 {
		t.Errorf("placeholder contact email should still fail, exit %d", code)
	}
	code, out, _ = run("--fix", "--dry-run", "--contact-email", "security@acme-widgets.io", dir)
	if code != 0 || !strings.Contains(out, "security@acme-widgets.io") {
		t.Errorf("real contact email should pass, exit %d\n%s", code, out)
	}
}

func TestFixUsesGitRemote(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	for _, args := range [][]string{{"init", "-q"}, {"remote", "add", "origin", "git@github.com:acme/from-remote.git"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Skipf("git: %v %s", err, out)
		}
	}
	code, out, _ := run("--fix", "--stdout", dir)
	if code != 0 || !strings.Contains(out, "https://github.com/acme/from-remote/security/advisories/new") {
		t.Errorf("exit %d\n%s", code, out)
	}
	_, out, _ = run("--fix", "--stdout", "--repo", "other/repo", dir)
	if !strings.Contains(out, "github.com/other/repo/security/advisories/new") {
		t.Errorf("--repo should override the remote:\n%s", out)
	}
}

func TestFixNeverOverwritesExisting(t *testing.T) {
	dir := copyFixture(t, "channel-only")
	before, _ := os.ReadFile(filepath.Join(dir, "SECURITY.md"))
	code, out, errOut := run("--fix", "--repo", "acme/widget", dir)
	if code != 1 {
		t.Errorf("exit %d, want 1 (suggestions only)", code)
	}
	after, _ := os.ReadFile(filepath.Join(dir, "SECURITY.md"))
	if string(before) != string(after) {
		t.Fatal("existing SECURITY.md was modified without --force")
	}
	norm := strings.ReplaceAll(out, "\r\n", "\n") // a CRLF checkout gives a CRLF diff
	if !strings.HasPrefix(norm, "--- a/SECURITY.md\n+++ b/SECURITY.md\n") || !strings.Contains(norm, "+## Supported versions") {
		t.Errorf("expected a suggested diff:\n%s", out)
	}
	if !strings.Contains(errOut, "not changing it") {
		t.Errorf("stderr: %s", errOut)
	}

	code, _, errOut = run("--fix", "--force", "--repo", "acme/widget", dir)
	if code != 0 {
		t.Fatalf("--force exit %d: %s", code, errOut)
	}
	after, _ = os.ReadFile(filepath.Join(dir, "SECURITY.md"))
	if !strings.HasPrefix(string(after), "# Security Policy") {
		t.Errorf("--force did not replace the file:\n%s", after)
	}
}

func TestFixForceDryRunKeepsFile(t *testing.T) {
	dir := copyFixture(t, "channel-only")
	before, _ := os.ReadFile(filepath.Join(dir, "SECURITY.md"))
	code, out, _ := run("--fix", "--force", "--dry-run", "--repo", "acme/widget", dir)
	after, _ := os.ReadFile(filepath.Join(dir, "SECURITY.md"))
	if code != 0 || string(before) != string(after) || !strings.HasPrefix(out, "# Security Policy") {
		t.Errorf("exit %d, changed=%v\n%s", code, string(before) != string(after), out)
	}
}

func TestFixRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	outside := filepath.Join(t.TempDir(), "target.md")
	if err := os.WriteFile(outside, []byte("keep"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "SECURITY.md")); err != nil {
		t.Skip("symlinks not available")
	}
	// A symlink leaving the root is rejected by Locate before anything is written.
	if code, _, _ := run("--fix", "--force", dir); code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
	if b, _ := os.ReadFile(outside); string(b) != "keep" {
		t.Fatal("symlink target was modified")
	}

	dangling := t.TempDir()
	if err := os.Symlink(filepath.Join(dangling, "nowhere.md"), filepath.Join(dangling, "SECURITY.md")); err != nil {
		t.Skip("symlinks not available")
	}
	run("--fix", "--repo", "acme/widget", dangling)
	if _, err := os.Stat(filepath.Join(dangling, "nowhere.md")); !os.IsNotExist(err) {
		t.Fatal("wrote through a dangling symlink")
	}
}

func TestFixRefusesSymlinkInsideRoot(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "POLICY.md"), []byte("Report to security@acme-widgets.io.\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("POLICY.md", filepath.Join(dir, "SECURITY.md")); err != nil {
		t.Skip("symlinks not available")
	}
	if code, _, errOut := run("--fix", "--force", "--repo", "acme/widget", dir); code != 2 {
		t.Errorf("exit %d, want 2: %s", code, errOut)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "POLICY.md")); !strings.HasPrefix(string(b), "Report to") {
		t.Fatal("symlink target was replaced")
	}
}

func TestFixGoodPolicyIsNoop(t *testing.T) {
	dir := copyFixture(t, "good")
	code, out, errOut := run("--fix", dir)
	if code != 0 || out != "" || !strings.Contains(errOut, "nothing to do") {
		t.Errorf("exit %d\n%s%s", code, out, errOut)
	}
}

func TestFixFlagValidation(t *testing.T) {
	for _, args := range [][]string{
		{"--dry-run", td("good")},
		{"--force", td("good")},
		{"--repo", "a/b", td("good")},
		{"--fix", "--repo", "not a repo", td("missing")},
		{"--fix", "--contact-email", "bad", td("missing")},
		{"--fix", "--contact-email", "a@b.io\ninjected", td("missing")},
	} {
		if code, _, _ := run(args...); code != 2 {
			t.Errorf("secmd %q: exit %d, want 2", args, code)
		}
	}
}
