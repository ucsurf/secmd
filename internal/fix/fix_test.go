package fix

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ucsurf/secmd/internal/policy"
)

func findingIDs(text string) []string {
	var out []string
	for _, f := range policy.Analyze("SECURITY.md", text).Findings {
		out = append(out, f.ID)
	}
	return out
}

func TestTemplateWithRealChannelPassesStrict(t *testing.T) {
	for _, o := range []Options{
		{Repo: "acme/widget"},
		{Repo: "acme/widget", ContactEmail: "security@acme-widgets.io"},
		{ContactEmail: "security@acme-widgets.io"},
	} {
		tmpl := Template(o)
		if ids := findingIDs(tmpl); len(ids) != 0 {
			t.Errorf("Template(%+v) findings %v:\n%s", o, ids, tmpl)
		}
	}
}

func TestTemplateWithOnlyPlaceholdersFailsChannel(t *testing.T) {
	for _, o := range []Options{{}, {ContactEmail: PlaceholderEmail}} {
		tmpl := Template(o)
		ids := findingIDs(tmpl)
		if len(ids) != 1 || ids[0] != "SM002" {
			t.Errorf("Template(%+v) findings %v, want [SM002]:\n%s", o, ids, tmpl)
		}
		if !strings.Contains(tmpl, "TODO") {
			t.Errorf("placeholder template should mark TODO:\n%s", tmpl)
		}
	}
}

func TestTemplateContent(t *testing.T) {
	tmpl := Template(Options{Repo: "acme/widget"})
	for _, want := range []string{
		"https://github.com/acme/widget/security/advisories/new",
		"do not open a public issue",
		"## Supported versions",
		"| Version | Supported |",
		"within 3 business days",
		PlaceholderEmail + " (TODO",
	} {
		if !strings.Contains(tmpl, want) {
			t.Errorf("template missing %q", want)
		}
	}
	if strings.Contains(Template(Options{}), "security/advisories/new") {
		t.Error("template without a repo must not contain an advisory link that looks real")
	}
}

func TestAdditionsMatchFindings(t *testing.T) {
	o := Options{Repo: "acme/widget"}
	if got := Additions([]string{"SM004", "SM005"}, o); strings.Contains(got, "Reporting a vulnerability") || !strings.Contains(got, "Supported versions") {
		t.Errorf("unexpected additions:\n%s", got)
	}
	if got := Additions([]string{"SM005"}, o); strings.Contains(got, "Supported versions") || !strings.Contains(got, "acknowledge") {
		t.Errorf("unexpected additions:\n%s", got)
	}
	if got := Additions([]string{"SM003"}, o); !strings.Contains(got, "security/advisories/new") {
		t.Errorf("SM003 additions should add a private channel:\n%s", got)
	}
	if got := Additions(nil, o); got != "" {
		t.Errorf("no findings should give no additions, got %q", got)
	}
}

func TestAdditionsAppliedPassStrict(t *testing.T) {
	root := filepath.Join("..", "..", "testdata")
	for _, dir := range []string{"channel-only", "no-contact", "public-issue-only", "commented-template", "negated-issue"} {
		l, err := policy.Locate(filepath.Join(root, dir))
		if err != nil {
			t.Fatal(err)
		}
		content, err := policy.Read(l)
		if err != nil {
			t.Fatal(err)
		}
		var ids []string
		for _, f := range policy.Analyze(l.Rel, content).Findings {
			ids = append(ids, f.ID)
		}
		merged := Append(content, Additions(ids, Options{Repo: "acme/widget"}))
		if got := findingIDs(merged); len(got) != 0 {
			t.Errorf("%s after additions: %v\n%s", dir, got, merged)
		}
	}
}

func TestDiffAppliesWithGitApply(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	for _, existing := range []string{"# Security\n\nHello.\n", "no trailing newline", "", "windows\r\nlines\r\n"} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "SECURITY.md"), []byte(existing), 0o644); err != nil {
			t.Fatal(err)
		}
		add := Additions([]string{"SM002", "SM004"}, Options{Repo: "acme/widget"})
		d := Diff("SECURITY.md", existing, add)
		// git apply reads the patch from a file. GNU patch rewrites line endings differently on Windows.
		if err := os.WriteFile(filepath.Join(dir, "suggest.diff"), []byte(d), 0o644); err != nil {
			t.Fatal(err)
		}
		// core.autocrlf=false: Git for Windows defaults to autocrlf=true, which
		// would turn LF lines into CRLF in the patched file.
		cmd := exec.Command("git", "-c", "core.autocrlf=false", "apply", "suggest.diff")
		cmd.Dir = dir
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("git apply failed for %q: %v\n%s\ndiff:\n%s", existing, err, out, d)
			continue
		}
		got, _ := os.ReadFile(filepath.Join(dir, "SECURITY.md"))
		if string(got) != Append(existing, add) {
			t.Errorf("patched content differs for %q:\n%q\nwant\n%q", existing, got, Append(existing, add))
		}
	}
}

func TestRepoFromRemoteURL(t *testing.T) {
	cases := map[string]string{
		"https://github.com/ucsurf/secmd.git":       "ucsurf/secmd",
		"https://github.com/ucsurf/secmd":           "ucsurf/secmd",
		"https://github.com/ucsurf/secmd/":          "ucsurf/secmd",
		"git@github.com:ucsurf/secmd.git":           "ucsurf/secmd",
		"ssh://git@github.com/ucsurf/secmd.git":     "ucsurf/secmd",
		"ssh://git@github.com:22/ucsurf/secmd.git":  "ucsurf/secmd",
		"git://github.com/ucsurf/secmd.git":         "ucsurf/secmd",
		"https://x-access-token@github.com/o/r.git": "o/r",
		"https://gitlab.com/ucsurf/secmd.git":       "",
		"https://github.com.evil.example/ucsurf/x":  "",
		"https://github.com/ucsurf/secmd/extra":     "",
		"https://github.com/ucsurf":                 "",
		"https://github.com/ucsurf/..":              "",
		"":                                          "",
	}
	for in, want := range cases {
		got, ok := RepoFromRemoteURL(in)
		if got != want || ok != (want != "") {
			t.Errorf("RepoFromRemoteURL(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
}

func TestRepoFromGit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	dir := t.TempDir()
	for _, args := range [][]string{{"init", "-q"}, {"remote", "add", "origin", "git@github.com:acme/widget.git"}} {
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("git %v: %v %s", args, err, out)
		}
	}
	if got, ok := RepoFromGit(dir); !ok || got != "acme/widget" {
		t.Errorf("RepoFromGit = %q, %v", got, ok)
	}
	none := t.TempDir()
	if got, ok := RepoFromGit(none); ok {
		// A temp dir may sit inside a repository; only fail if git says so.
		out, err := exec.Command("git", "-C", none, "remote", "get-url", "origin").Output()
		if err != nil {
			t.Errorf("RepoFromGit found %q outside a repository", got)
		}
		_ = out
	}
}

func TestValidEmail(t *testing.T) {
	for _, s := range []string{"security@acme-widgets.io", "a.b+c@example.com"} {
		if !ValidEmail(s) {
			t.Errorf("ValidEmail(%q) = false", s)
		}
	}
	for _, s := range []string{"", "nope", "a@b", "a b@c.io", "a@c.io\n# injected", "<a@c.io>"} {
		if ValidEmail(s) {
			t.Errorf("ValidEmail(%q) = true", s)
		}
	}
}
