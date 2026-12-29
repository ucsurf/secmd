package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func ids(a Analysis) []string {
	out := []string{}
	for _, f := range a.Findings {
		out = append(out, f.ID)
	}
	return out
}

func analyzeFixture(t *testing.T, dir string) (Located, Analysis) {
	t.Helper()
	root := filepath.Join("..", "..", "testdata", dir)
	l, err := Locate(root)
	if err != nil {
		t.Fatalf("Locate(%s): %v", dir, err)
	}
	text, err := Read(l)
	if err != nil {
		t.Fatal(err)
	}
	return l, Analyze(l.Rel, text)
}

func TestFixtures(t *testing.T) {
	cases := []struct {
		dir      string
		rel      string
		findings []string
		channels []string
	}{
		{"good", "SECURITY.md", []string{}, []string{"advisory-link", "email", "github-pvr"}},
		{"good-github-dir", ".github/SECURITY.md", []string{}, []string{"advisory-link", "email", "github-pvr"}},
		{"good-docs-dir", "docs/SECURITY.md", []string{}, []string{"advisory-link", "email", "github-pvr"}},
		{"precedence", "SECURITY.md", []string{}, []string{"advisory-link", "email", "github-pvr"}},
		{"public-issue-only", "SECURITY.md", []string{"SM003"}, []string{}},
		{"no-contact", "SECURITY.md", []string{"SM002"}, []string{}},
		{"channel-only", "SECURITY.md", []string{"SM004", "SM005"}, []string{"email"}},
		{"commented-template", "SECURITY.md", []string{"SM002", "SM004", "SM005"}, []string{}},
		{"pvr-wording", "SECURITY.md", []string{}, []string{"github-pvr"}},
		{"bounty", "SECURITY.md", []string{}, []string{"bounty-platform"}},
		{"negated-issue", "SECURITY.md", []string{"SM002", "SM004", "SM005"}, []string{}},
	}
	for _, c := range cases {
		t.Run(c.dir, func(t *testing.T) {
			l, a := analyzeFixture(t, c.dir)
			if l.Rel != c.rel {
				t.Errorf("file = %q, want %q", l.Rel, c.rel)
			}
			if got := ids(a); !reflect.DeepEqual(got, c.findings) {
				t.Errorf("findings = %v, want %v", got, c.findings)
			}
			if !reflect.DeepEqual(a.Channels, c.channels) {
				t.Errorf("channels = %v, want %v", a.Channels, c.channels)
			}
		})
	}
}

func TestPublicIssueLineNumber(t *testing.T) {
	_, a := analyzeFixture(t, "public-issue-only")
	if len(a.Findings) != 1 || a.Findings[0].Line != 9 {
		t.Fatalf("want SM003 on line 9, got %+v", a.Findings)
	}
}

func TestMissing(t *testing.T) {
	if _, err := Locate(filepath.Join("..", "..", "testdata", "missing")); err != ErrNotFound {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}

func TestLowercaseFileName(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "security.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	l, err := Locate(dir)
	if err != nil || l.Rel != "security.md" {
		t.Fatalf("got %+v, %v", l, err)
	}
}

func TestSymlinkEscapeRejected(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret.md")
	if err := os.WriteFile(outside, []byte("outside"), 0o644); err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "SECURITY.md")); err != nil {
		t.Skip("symlinks not available:", err)
	}
	if _, err := Locate(root); err == nil || err == ErrNotFound {
		t.Fatalf("want an escape error, got %v", err)
	}
}

func TestSymlinkInsideRootAllowed(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "POLICY.md"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("POLICY.md", filepath.Join(root, "SECURITY.md")); err != nil {
		t.Skip("symlinks not available:", err)
	}
	if _, err := Locate(root); err != nil {
		t.Fatalf("Locate: %v", err)
	}
}

func TestOversizedPolicy(t *testing.T) {
	dir := t.TempDir()
	big := make([]byte, MaxPolicyBytes+10)
	if err := os.WriteFile(filepath.Join(dir, "SECURITY.md"), big, 0o644); err != nil {
		t.Fatal(err)
	}
	l, err := Locate(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Read(l); err == nil {
		t.Fatal("want an error for an oversized file")
	}
}

func TestChannelNotFooledByLookalikes(t *testing.T) {
	for _, s := range []string{
		"clone with git@github.com:example/repo.git",
		"see logo@2x.png",
		"mail noreply@example.org",
		"visit hackerone dot com",
	} {
		if got := Channels(s); len(got) != 0 {
			t.Errorf("Channels(%q) = %v, want none", s, got)
		}
	}
}

func TestPVRWordingNeedsAPlace(t *testing.T) {
	if got := Channels("We support private vulnerability reporting."); len(got) != 0 {
		t.Errorf("wording alone should not count, got %v", got)
	}
}

func TestIssueAdviceVariants(t *testing.T) {
	yes := []string{
		"Please file an issue describing the bug.",
		"Report vulnerabilities in the issue tracker.",
		"Report problems via GitHub issues.",
		"Use https://github.com/o/r/issues/new for everything.",
	}
	no := []string{
		"Do not open a public issue.",
		"Report security problems privately.",
		"Report security issues to the maintainers.",
	}
	for _, s := range yes {
		if publicIssueLine(s) == 0 {
			t.Errorf("want public-issue match: %q", s)
		}
	}
	for _, s := range no {
		if publicIssueLine(s) != 0 {
			t.Errorf("want no match: %q", s)
		}
	}
}

func TestPlaceholderEmailsAreNotChannels(t *testing.T) {
	for _, s := range []string{
		"Report to security@example.com",
		"Report to security@example.org",
		"Report to security@example.net",
		"Report to security@mail.example.com",
		"Report to security@project.example",
		"Report to security@project.invalid",
		"Report to security@project.test",
	} {
		if got := Channels(s); len(got) != 0 {
			t.Errorf("Channels(%q) = %v, want none", s, got)
		}
		if got := ids(Analyze("SECURITY.md", s)); len(got) == 0 || got[0] != "SM002" {
			t.Errorf("Analyze(%q) = %v, want SM002", s, got)
		}
	}
	for _, s := range []string{"Report to security@acme-widgets.io", "Report to security@example.com.acme.io", "Report to a@example.org plus b@acme.io"} {
		if got := Channels(s); len(got) != 1 || got[0] != "email" {
			t.Errorf("Channels(%q) = %v, want [email]", s, got)
		}
	}
}

func TestPlaceholderAdvisoryLinksAreNotChannels(t *testing.T) {
	for _, s := range []string{
		"https://github.com/<owner>/<repo>/security/advisories/new",
		"https://github.com/OWNER/REPO/security/advisories/new",
		"https://github.com/OWNER/REPOSITORY/security/advisories/new",
		"https://github.com/{owner}/{repo}/security/advisories/new",
		"https://github.com/your-org/your-repo/security/advisories/new",
	} {
		if got := Channels(s); len(got) != 0 {
			t.Errorf("Channels(%q) = %v, want none", s, got)
		}
	}
	for _, s := range []string{
		"https://github.com/acme/widget/security/advisories/new",
		"https://github.com/example-org/examplelib/security/advisories/new",
		"see security/advisories/new",
		"https://github.com/OWNER/REPO/security/advisories/new and https://github.com/acme/widget/security/advisories/new",
	} {
		if got := Channels(s); len(got) != 1 || got[0] != "advisory-link" {
			t.Errorf("Channels(%q) = %v, want [advisory-link]", s, got)
		}
	}
}
