package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ucsurf/secmd/internal/fix"
	"github.com/ucsurf/secmd/internal/policy"
	"github.com/ucsurf/secmd/internal/pvr"
)

type fixOptions struct {
	dryRun, stdout, force bool
	contactEmail, repo    string
}

// fixable lists the findings --fix can address.
var fixable = map[string]bool{"SM001": true, "SM002": true, "SM003": true, "SM004": true, "SM005": true}

// runFix implements secmd --fix. Exit codes: 0 done or nothing to do, 1 the
// result still fails (a placeholder channel is left, or suggestions were only
// printed for an existing file), 2 tool error.
func runFix(root string, o fixOptions, stdout, stderr io.Writer) int {
	opts := fix.Options{ContactEmail: o.contactEmail}
	switch {
	case o.repo != "":
		opts.Repo = o.repo
	default:
		if r, ok := fix.RepoFromGit(root); ok {
			opts.Repo = r
		}
	}
	printOnly := o.dryRun || o.stdout

	loc, err := policy.Locate(root)
	switch {
	case errors.Is(err, policy.ErrNotFound):
		tmpl := fix.Template(opts)
		if printOnly {
			fmt.Fprint(stdout, tmpl)
		} else {
			target := filepath.Join(root, "SECURITY.md")
			if err := writeNew(target, []byte(tmpl)); err != nil {
				fmt.Fprintf(stderr, "secmd: %v\n", err)
				return 2
			}
			fmt.Fprintf(stderr, "secmd: wrote %s\n", target)
		}
		return reportTemplate(tmpl, opts, stderr)

	case err != nil:
		fmt.Fprintf(stderr, "secmd: %v\n", err)
		return 2
	}

	content, err := policy.Read(loc)
	if err != nil {
		fmt.Fprintf(stderr, "secmd: %v\n", err)
		return 2
	}
	var ids []string
	for _, f := range policy.Analyze(loc.Rel, content).Findings {
		if fixable[f.ID] {
			ids = append(ids, f.ID)
		}
	}
	if len(ids) == 0 {
		fmt.Fprintf(stderr, "secmd: %s has no findings that --fix can address; nothing to do\n", loc.Rel)
		return 0
	}

	if o.force {
		tmpl := fix.Template(opts)
		if printOnly {
			fmt.Fprint(stdout, tmpl)
			fmt.Fprintf(stderr, "secmd: dry run; %s would be replaced with the template above\n", loc.Rel)
		} else {
			if err := overwrite(filepath.Join(root, filepath.FromSlash(loc.Rel)), []byte(tmpl)); err != nil {
				fmt.Fprintf(stderr, "secmd: %v\n", err)
				return 2
			}
			fmt.Fprintf(stderr, "secmd: replaced %s with the template\n", loc.Rel)
		}
		return reportTemplate(tmpl, opts, stderr)
	}

	add := fix.Additions(ids, opts)
	fmt.Fprintf(stderr, "secmd: %s exists (%s); not changing it. Suggested additions:\n", loc.Rel, strings.Join(ids, ", "))
	fmt.Fprint(stdout, fix.Diff(loc.Rel, content, add))
	merged := fix.Append(content, add)
	if bad := failing(policy.Analyze(loc.Rel, merged)); len(bad) > 0 {
		fmt.Fprintf(stderr, "secmd: after these additions the policy would still report %s; fill in a real private channel\n", strings.Join(bad, ", "))
	}
	fmt.Fprintln(stderr, "secmd: apply the diff yourself, or pass --force to replace the file with a fresh template")
	return 1
}

// reportTemplate checks generated content the way --strict does.
func reportTemplate(tmpl string, opts fix.Options, stderr io.Writer) int {
	bad := failing(policy.Analyze("SECURITY.md", tmpl))
	if len(bad) == 0 {
		fmt.Fprintln(stderr, "secmd: the template passes secmd --strict")
		return 0
	}
	fmt.Fprintf(stderr, "secmd: the template still reports %s: no real private channel is known.\n", strings.Join(bad, ", "))
	if opts.Repo == "" {
		fmt.Fprintln(stderr, "secmd: pass --repo owner/repo, or add a real contact with --contact-email, and fill in the TODO lines")
	}
	return 1
}

func failing(a policy.Analysis) []string {
	var out []string
	for _, f := range a.Findings {
		out = append(out, f.ID)
	}
	return out
}

// writeNew creates path, failing if anything already exists there (including
// a symlink, dangling or not).
func writeNew(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists; not overwriting", path)
		}
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil {
		return werr
	}
	return cerr
}

// overwrite replaces a regular file. It refuses symlinks and other
// non-regular files.
func overwrite(path string, data []byte) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file; refusing to replace it", path)
	}
	return os.WriteFile(path, data, fi.Mode().Perm())
}

func validateFixFlags(fixMode bool, o fixOptions, repoSet, emailSet bool, stderr io.Writer) bool {
	if !fixMode && (o.dryRun || o.stdout || o.force || repoSet || emailSet) {
		fmt.Fprintln(stderr, "secmd: --dry-run, --stdout, --force, --repo and --contact-email only work with --fix")
		return false
	}
	if repoSet && !pvr.ValidRepo(o.repo) {
		fmt.Fprintf(stderr, "secmd: --repo wants owner/repo, got %q\n", o.repo)
		return false
	}
	if emailSet && !fix.ValidEmail(o.contactEmail) {
		fmt.Fprintf(stderr, "secmd: --contact-email wants a plain email address, got %q\n", o.contactEmail)
		return false
	}
	return true
}
