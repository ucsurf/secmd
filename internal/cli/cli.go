// Package cli wires flags, checks and output together.
package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"github.com/ucsurf/secmd/internal/policy"
	"github.com/ucsurf/secmd/internal/pvr"
	"github.com/ucsurf/secmd/internal/report"
)

// Version is set at build time with -ldflags. When it is left at its
// default (ending in -dev), the version recorded by the Go toolchain is
// used instead, so `go install ...@vX.Y.Z` reports X.Y.Z.
var Version = "0.1.1-dev"

// resolveVersion picks the version to report. injected is the value of
// Version; module is debug.BuildInfo.Main.Version.
func resolveVersion(injected, module string) string {
	if injected != "" && !strings.HasSuffix(injected, "-dev") {
		return injected
	}
	if module != "" && module != "(devel)" {
		return strings.TrimPrefix(module, "v")
	}
	if injected != "" {
		return injected
	}
	return "dev"
}

func currentVersion() string {
	module := ""
	if info, ok := debug.ReadBuildInfo(); ok {
		module = info.Main.Version
	}
	return resolveVersion(Version, module)
}

// NewPVRClient builds the client used for --check-pvr. Tests replace it.
var NewPVRClient = func(token string) *pvr.Client { return pvr.New(token) }

const usage = `secmd checks a repository's SECURITY.md.

Usage:
  secmd [flags] [path]

path is the repository root and defaults to the current directory.

Flags:
`

// Run executes secmd and returns the process exit code:
// 0 clean, 1 findings that fail, 2 tool error.
func Run(args []string, stdout, stderr io.Writer, getenv func(string) string) int {
	fs := flag.NewFlagSet("secmd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	format := fs.String("format", "text", "output format: text, json or sarif")
	asJSON := fs.Bool("json", false, "shorthand for --format json")
	strict := fs.Bool("strict", false, "treat warnings as failures")
	checkPVR := fs.String("check-pvr", "", "also ask GitHub whether private vulnerability reporting is on for owner/repo (network)")
	showVersion := fs.Bool("version", false, "print the version and exit")

	var pos []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return 0
			}
			return 2
		}
		if fs.NArg() == 0 {
			break
		}
		pos = append(pos, fs.Arg(0))
		rest = fs.Args()[1:]
	}
	if *showVersion {
		fmt.Fprintf(stdout, "secmd %s\n", currentVersion())
		return 0
	}
	if *asJSON {
		*format = "json"
	}
	switch *format {
	case "text", "json", "sarif":
	default:
		fmt.Fprintf(stderr, "secmd: unknown format %q (use text, json or sarif)\n", *format)
		return 2
	}
	if len(pos) > 1 {
		fmt.Fprintln(stderr, "secmd: only one path is accepted")
		return 2
	}
	root := "."
	if len(pos) == 1 {
		root = pos[0]
	}
	if *checkPVR != "" && !pvr.ValidRepo(*checkPVR) {
		fmt.Fprintf(stderr, "secmd: --check-pvr wants owner/repo, got %q\n", *checkPVR)
		return 2
	}
	fi, err := os.Stat(root)
	if err != nil || !fi.IsDir() {
		fmt.Fprintf(stderr, "secmd: %s is not a readable directory\n", root)
		return 2
	}

	res := report.Result{Version: currentVersion(), Path: root, Strict: *strict}
	loc, err := policy.Locate(root)
	switch {
	case errors.Is(err, policy.ErrNotFound):
		res.Findings = append(res.Findings, policy.NewFinding("SM001",
			"No SECURITY.md, .github/SECURITY.md or docs/SECURITY.md found.", "", 0))
	case err != nil:
		fmt.Fprintf(stderr, "secmd: %v\n", err)
		return 2
	default:
		content, err := policy.Read(loc)
		if err != nil {
			fmt.Fprintf(stderr, "secmd: %v\n", err)
			return 2
		}
		res.PolicyFile = loc.Rel
		a := policy.Analyze(loc.Rel, content)
		res.Channels = a.Channels
		res.Findings = a.Findings
	}

	if *checkPVR != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		pr := NewPVRClient(getenv("GITHUB_TOKEN")).Check(ctx, *checkPVR)
		res.PVR = map[pvr.Status]string{pvr.Enabled: "enabled", pvr.Disabled: "disabled", pvr.Unknown: "unknown"}[pr.Status]
		switch pr.Status {
		case pvr.Disabled:
			res.Findings = append(res.Findings, policy.NewFinding("SM006", *checkPVR+": "+pr.Detail+".", "", 0))
		case pvr.Unknown:
			res.Findings = append(res.Findings, policy.NewFinding("SM007", *checkPVR+": "+pr.Detail+".", "", 0))
		}
	}

	res.Finish()
	var werr error
	switch *format {
	case "json":
		werr = report.JSON(stdout, res)
	case "sarif":
		werr = report.SARIF(stdout, res)
	default:
		report.Text(stdout, res)
	}
	if werr != nil {
		fmt.Fprintf(stderr, "secmd: writing output: %v\n", werr)
		return 2
	}
	if !res.Pass {
		return 1
	}
	return 0
}
