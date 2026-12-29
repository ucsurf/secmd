// Package fix builds SECURITY.md templates and suggested additions for
// `secmd --fix`.
package fix

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/ucsurf/secmd/internal/pvr"
)

// PlaceholderEmail is the contact address written when none is given. It is a
// reserved example domain, which secmd does not count as a channel.
const PlaceholderEmail = "security@example.com"

// Options for template generation.
type Options struct {
	Repo         string // owner/repo, or "" for a placeholder link
	ContactEmail string // "" for the TODO placeholder
}

// Template returns a complete SECURITY.md that passes secmd --strict when
// Repo is set or ContactEmail is a real address.
func Template(o Options) string {
	var b strings.Builder
	b.WriteString("# Security Policy\n\n")
	b.WriteString("## Supported versions\n\n")
	b.WriteString("Only the latest release receives security fixes.\n\n")
	b.WriteString("| Version | Supported |\n| ------- | --------- |\n| latest  | yes       |\n| older   | no        |\n\n")
	b.WriteString(reportSection(o))
	return b.String()
}

func channelLines(o Options) string {
	var b strings.Builder
	if o.Repo != "" {
		fmt.Fprintf(&b, "- GitHub private vulnerability reporting: https://github.com/%s/security/advisories/new\n", o.Repo)
	} else {
		b.WriteString("- TODO: enable GitHub private vulnerability reporting for this repository and link its advisory form here.\n")
	}
	if o.ContactEmail != "" {
		fmt.Fprintf(&b, "- or email %s\n", o.ContactEmail)
	} else {
		fmt.Fprintf(&b, "- or email %s (TODO: replace with your security contact, or delete this line)\n", PlaceholderEmail)
	}
	return b.String()
}

func reportSection(o Options) string {
	return "## Reporting a vulnerability\n\n" +
		"Please report vulnerabilities privately:\n\n" +
		channelLines(o) +
		"\nPlease do not open a public issue for an unfixed vulnerability.\n\n" +
		"We acknowledge reports within 3 business days and aim to send a first\n" +
		"assessment within 10 days.\n"
}

// Additions returns the sections to append to an existing policy that has the
// given finding ids (SM002 to SM005). It returns "" when nothing applies.
func Additions(ids []string, o Options) string {
	has := map[string]bool{}
	for _, id := range ids {
		has[id] = true
	}
	var parts []string
	if has["SM004"] {
		parts = append(parts, "## Supported versions\n\nOnly the latest release receives security fixes.\n\n"+
			"| Version | Supported |\n| ------- | --------- |\n| latest  | yes       |\n| older   | no        |\n")
	}
	if has["SM002"] || has["SM003"] {
		parts = append(parts, reportSection(o))
	} else if has["SM005"] {
		parts = append(parts, "We acknowledge reports within 3 business days and aim to send a first\n"+
			"assessment within 10 days.\n")
	}
	return strings.Join(parts, "\n")
}

// Append joins additions to existing content with a blank line between.
// If the existing content uses CRLF line endings, the appended part does too.
func Append(existing, additions string) string {
	if additions == "" {
		return existing
	}
	nl := "\n"
	if strings.Contains(existing, "\r\n") {
		nl = "\r\n"
		additions = toCRLF(additions)
	}
	s := existing
	if s != "" && !strings.HasSuffix(s, "\n") {
		s += nl
	}
	if s != "" {
		s += nl
	}
	return s + additions
}

func toCRLF(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

// Diff returns a unified diff that appends additions to the file at rel.
// For a CRLF file every diff line ends with CRLF, as git diff writes it, so
// the patch keeps the file's line endings.
func Diff(rel, existing, additions string) string {
	if additions == "" {
		return ""
	}
	cr := ""
	if strings.Contains(existing, "\r\n") {
		cr = "\r"
		additions = toCRLF(additions)
	}
	lines := splitLines(existing)
	noNL := existing != "" && !strings.HasSuffix(existing, "\n")
	var b strings.Builder
	fmt.Fprintf(&b, "--- a/%s%s\n+++ b/%s%s\n", rel, cr, rel, cr)
	start := len(lines) - 2
	if start < 0 {
		start = 0
	}
	ctx := lines[start:]
	oldCount := len(ctx)
	add := splitLines(additions)
	newCount := len(ctx) + len(add)
	if len(lines) > 0 {
		newCount++ // blank separator line
	}
	oldStart, newStart := start+1, start+1
	if len(lines) == 0 {
		oldStart, newStart = 0, 1
	}
	fmt.Fprintf(&b, "@@ -%d,%d +%d,%d @@%s\n", oldStart, oldCount, newStart, newCount, cr)
	for i, l := range ctx {
		l = strings.TrimSuffix(l, "\r")
		if noNL && i == len(ctx)-1 {
			fmt.Fprintf(&b, "-%s\n\\ No newline at end of file%s\n+%s%s%s\n", l, cr, l, cr, "")
			continue
		}
		fmt.Fprintf(&b, " %s%s\n", l, cr)
	}
	if len(lines) > 0 {
		b.WriteString("+" + cr + "\n")
	}
	for _, l := range add {
		fmt.Fprintf(&b, "+%s%s\n", strings.TrimSuffix(l, "\r"), cr)
	}
	return b.String()
}

func splitLines(s string) []string {
	if s == "" {
		return nil
	}
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

var remoteRe = regexp.MustCompile(`^(?:(?:https?|ssh|git)://(?:[^@/]+@)?github\.com(?::\d+)?/|(?:[^@/:]+@)?github\.com:)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$`)

// RepoFromRemoteURL returns owner/repo when url is a github.com remote.
func RepoFromRemoteURL(url string) (string, bool) {
	m := remoteRe.FindStringSubmatch(strings.TrimSpace(url))
	if m == nil {
		return "", false
	}
	repo := m[1] + "/" + m[2]
	if !pvr.ValidRepo(repo) || m[2] == "." {
		return "", false
	}
	return repo, true
}

// RepoFromGit returns owner/repo from `git remote get-url origin` run in dir.
func RepoFromGit(dir string) (string, bool) {
	cmd := exec.Command("git", "-C", dir, "remote", "get-url", "origin")
	cmd.Env = append(cmd.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	return RepoFromRemoteURL(string(out))
}

var emailRe = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}$`)

// ValidEmail reports whether s is a single plain email address.
func ValidEmail(s string) bool { return emailRe.MatchString(s) }
