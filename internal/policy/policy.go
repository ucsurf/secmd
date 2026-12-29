// Package policy finds a repository's security policy and checks its content.
package policy

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// MaxPolicyBytes is the largest policy file secmd will read.
const MaxPolicyBytes = 1 << 20

// Candidates lists the places GitHub looks for a policy, in the order secmd
// tries them. The first one that exists wins.
var Candidates = []string{"SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md"}

// ErrNotFound means none of the candidate locations holds a policy file.
var ErrNotFound = errors.New("no security policy found")

// Severity of a finding.
type Severity string

// Severity values.
const (
	Error   Severity = "error"
	Warning Severity = "warning"
	Info    Severity = "info"
)

// Rule describes one check.
type Rule struct {
	ID       string
	Name     string
	Severity Severity
	Short    string
	Help     string
}

// Rules is the full rule table. SARIF output lists every rule.
var Rules = []Rule{
	{"SM001", "policy-missing", Error, "No security policy file",
		"Add SECURITY.md, .github/SECURITY.md or docs/SECURITY.md so reporters know where to go."},
	{"SM002", "no-reporting-channel", Error, "Policy names no private reporting channel",
		"Add a security email address, a GitHub private vulnerability reporting link (security/advisories/new), or a HackerOne, Bugcrowd, Intigriti or YesWeHack program link."},
	{"SM003", "public-issue-only", Error, "Policy sends reporters to a public issue",
		"A public issue discloses an unfixed vulnerability to everyone. Offer a private channel instead."},
	{"SM004", "no-supported-versions", Warning, "Policy does not say which versions get fixes",
		"Add a short section that says which releases receive security fixes."},
	{"SM005", "no-response-time", Warning, "Policy gives no acknowledgment or response time",
		"Say how soon reporters can expect an acknowledgment, for example within 3 business days."},
	{"SM006", "pvr-disabled", Warning, "GitHub private vulnerability reporting is off",
		"Enable private vulnerability reporting in the repository's Security settings, or remove the claim from the policy."},
	{"SM007", "pvr-unknown", Info, "Could not determine private vulnerability reporting status",
		"The GitHub API did not answer clearly. Set GITHUB_TOKEN with repository access, or check the repository's Security settings by hand."},
}

// RuleByID returns the rule with the given id.
func RuleByID(id string) Rule {
	for _, r := range Rules {
		if r.ID == id {
			return r
		}
	}
	return Rule{ID: id, Name: id, Severity: Warning}
}

// Finding is one problem found in a policy.
type Finding struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Severity Severity `json:"severity"`
	Message  string   `json:"message"`
	File     string   `json:"file,omitempty"`
	Line     int      `json:"line,omitempty"`
}

// NewFinding builds a finding from a rule id.
func NewFinding(id, message, file string, line int) Finding {
	r := RuleByID(id)
	return Finding{ID: r.ID, Name: r.Name, Severity: r.Severity, Message: message, File: file, Line: line}
}

// Located is a policy file found inside a repository root.
type Located struct {
	Rel  string // slash separated path relative to the root, e.g. ".github/SECURITY.md"
	Path string // path on disk to read
}

// Locate finds the policy file under root. Matching ignores letter case of the
// file name. A file that resolves outside the root through a symlink is an error.
func Locate(root string) (Located, error) {
	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return Located{}, err
	}
	for _, c := range Candidates {
		dir, base := path.Split(c)
		entries, err := os.ReadDir(filepath.Join(rootReal, filepath.FromSlash(dir)))
		if err != nil {
			continue
		}
		name := ""
		for _, e := range entries {
			if e.Name() == base {
				name = e.Name()
				break
			}
		}
		if name == "" {
			for _, e := range entries {
				if strings.EqualFold(e.Name(), base) {
					name = e.Name()
					break
				}
			}
		}
		if name == "" {
			continue
		}
		full := filepath.Join(rootReal, filepath.FromSlash(dir), name)
		real, err := filepath.EvalSymlinks(full)
		if err != nil {
			continue // broken symlink
		}
		fi, err := os.Stat(real)
		if err != nil || !fi.Mode().IsRegular() {
			continue
		}
		rel := dir + name
		if !within(rootReal, real) {
			return Located{}, fmt.Errorf("%s resolves outside the repository root", rel)
		}
		return Located{Rel: rel, Path: real}, nil
	}
	return Located{}, ErrNotFound
}

func within(root, p string) bool {
	r, err := filepath.Rel(root, p)
	if err != nil {
		return false
	}
	return r != ".." && !strings.HasPrefix(r, ".."+string(filepath.Separator))
}

// Read loads a located policy file, refusing files over MaxPolicyBytes.
func Read(l Located) (string, error) {
	f, err := os.Open(l.Path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxPolicyBytes+1))
	if err != nil {
		return "", err
	}
	if len(b) > MaxPolicyBytes {
		return "", fmt.Errorf("%s is larger than %d bytes", l.Rel, MaxPolicyBytes)
	}
	return string(b), nil
}

// Analysis is the outcome of checking one policy's text.
type Analysis struct {
	Channels []string
	Findings []Finding
}

var (
	htmlComment = regexp.MustCompile(`(?s)<!--.*?-->`)

	emailRe = regexp.MustCompile(`(?i)([a-z0-9._%+-]+)@([a-z0-9-]+(?:\.[a-z0-9-]+)*\.([a-z]{2,}))`)

	advisoryRe = regexp.MustCompile(`(?i)security/advisories/new`)
	platformRe = regexp.MustCompile(`(?i)\b(hackerone|bugcrowd|intigriti|yeswehack)\.com\b`)

	pvrWordsRe = regexp.MustCompile(`(?i)private\s+(vulnerability|security)\s+(reporting|advisor)`)
	pvrWhereRe = regexp.MustCompile(`(?i)github\.com/[^\s)>\]]*security|security\s+tab|report\s+a\s+vulnerability`)

	advisoryURLRe = regexp.MustCompile(`(?i)(?:github\.com/)?([^\s/()\[\]"']+)/([^\s/()\[\]"']+)/security/advisories/new`)

	versionsRe = regexp.MustCompile(`(?i)supported\s+versions?|versions?\s+(that\s+are\s+)?supported|version\s+support|supported\s+releases?|release\s+support|security\s+support|support\s+(policy|window|period)|support(ed)?\b[^.\n]{0,60}\b(latest|most recent|newest|current)\b|\b(latest|most recent|newest|current)\b[^.\n]{0,60}\bsupport`)
	responseRe = regexp.MustCompile(`(?i)acknowledg|respon(d|se)|reply|get back to you|within\s+\d+|\d+\s+(business\s+)?(hours?|days?|weeks?)\b|timeline|triage`)

	issueVerbRe = regexp.MustCompile(`(?i)\b(open|file|create|submit|raise|post|log)\b[^.\n]{0,40}\bissues?\b`)
	issueViaRe  = regexp.MustCompile(`(?i)\breport\w*\b[^.\n]{0,80}\b(via|on|in|using|through|with)\s+(the\s+|a\s+|an\s+)?(github\s+|public\s+)*issues?\b`)
	issueURLRe  = regexp.MustCompile(`(?i)/issues/new|issue\s+tracker`)
	negationRe  = regexp.MustCompile(`(?i)\b(do\s+not|don'?t|dont|never|not|avoid|instead\s+of|rather\s+than|without)\b`)

	notChannelLocal = map[string]bool{"git": true, "noreply": true, "no-reply": true, "donotreply": true, "do-not-reply": true}
	imageTLD        = map[string]bool{"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "webp": true}
)

// stripComments blanks out HTML comments but keeps line numbers intact.
func stripComments(s string) string {
	return htmlComment.ReplaceAllStringFunc(s, func(m string) string {
		return strings.Repeat("\n", strings.Count(m, "\n"))
	})
}

// Channels returns the kinds of private reporting channel the text names.
// Placeholder addresses (example.com and the other reserved example domains)
// and advisory links whose owner or repository is a placeholder such as
// <owner>/<repo> or OWNER/REPO do not count.
func Channels(text string) []string {
	set := map[string]bool{}
	for _, m := range emailRe.FindAllStringSubmatch(text, -1) {
		if notChannelLocal[strings.ToLower(m[1])] || imageTLD[strings.ToLower(m[3])] || PlaceholderDomain(m[2]) {
			continue
		}
		set["email"] = true
		break
	}
	if hasAdvisoryLink(text) {
		set["advisory-link"] = true
	}
	if platformRe.MatchString(text) {
		set["bounty-platform"] = true
	}
	if pvrWordsRe.MatchString(text) && pvrWhereRe.MatchString(text) {
		set["github-pvr"] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// publicIssueLine returns the 1-based line that tells reporters to use a public
// issue, or 0 when there is none. Lines that negate the advice ("do not open an
// issue") are skipped.
func publicIssueLine(text string) int {
	for i, line := range strings.Split(text, "\n") {
		if negationRe.MatchString(line) {
			continue
		}
		if issueVerbRe.MatchString(line) || issueViaRe.MatchString(line) || issueURLRe.MatchString(line) {
			return i + 1
		}
	}
	return 0
}

// Analyze checks the text of a policy file found at rel.
func Analyze(rel, content string) Analysis {
	text := stripComments(content)
	a := Analysis{Channels: Channels(text)}
	if len(a.Channels) == 0 {
		if n := publicIssueLine(text); n > 0 {
			a.Findings = append(a.Findings, NewFinding("SM003",
				"The only reporting advice is to open a public issue. Name a private channel instead.", rel, n))
		} else {
			a.Findings = append(a.Findings, NewFinding("SM002",
				"No email address, advisory link or bounty platform link found.", rel, 0))
		}
	}
	if !versionsRe.MatchString(text) {
		a.Findings = append(a.Findings, NewFinding("SM004",
			"No supported versions section found.", rel, 0))
	}
	if !responseRe.MatchString(text) {
		a.Findings = append(a.Findings, NewFinding("SM005",
			"No acknowledgment or response time language found.", rel, 0))
	}
	return a
}

// PlaceholderDomain reports whether an email domain is reserved for examples
// and documentation (RFC 2606 and RFC 6761), so mail sent there goes nowhere.
func PlaceholderDomain(domain string) bool {
	d := strings.ToLower(strings.TrimSuffix(domain, "."))
	for _, base := range []string{"example.com", "example.net", "example.org", "example.edu"} {
		if d == base || strings.HasSuffix(d, "."+base) {
			return true
		}
	}
	for _, tld := range []string{".example", ".invalid", ".test", ".localhost"} {
		if strings.HasSuffix(d, tld) {
			return true
		}
	}
	return d == "localhost"
}

var placeholderSegments = map[string]bool{
	"owner": true, "repo": true, "repository": true, "org": true, "organization": true,
	"user": true, "username": true, "your-org": true, "your-repo": true, "your_org": true,
	"your_repo": true, "your-username": true, "yourusername": true, "yourorg": true,
	"yourrepo": true, "todo": true,
}

func placeholderSegment(seg string) bool {
	if strings.ContainsAny(seg, "<>{}[]") {
		return true
	}
	return placeholderSegments[strings.ToLower(seg)]
}

// hasAdvisoryLink reports whether text links to a real advisory form. A link
// counts unless every advisory link in the text has a placeholder owner or
// repository.
func hasAdvisoryLink(text string) bool {
	if !advisoryRe.MatchString(text) {
		return false
	}
	ms := advisoryURLRe.FindAllStringSubmatch(text, -1)
	if len(ms) == 0 {
		return true
	}
	for _, m := range ms {
		if !placeholderSegment(m[1]) && !placeholderSegment(m[2]) {
			return true
		}
	}
	return false
}
