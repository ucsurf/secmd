// Package report renders a secmd result as text, JSON or SARIF.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/ucsurf/secmd/internal/policy"
)

// Summary counts findings by severity.
type Summary struct {
	Errors   int `json:"errors"`
	Warnings int `json:"warnings"`
	Info     int `json:"info"`
}

// Result is everything one run produces.
type Result struct {
	Tool       string           `json:"tool"`
	Version    string           `json:"version"`
	Path       string           `json:"path"`
	PolicyFile string           `json:"policy_file,omitempty"`
	Channels   []string         `json:"channels"`
	PVR        string           `json:"pvr,omitempty"`
	Findings   []policy.Finding `json:"findings"`
	Summary    Summary          `json:"summary"`
	Strict     bool             `json:"strict"`
	Pass       bool             `json:"pass"`
}

// Finish fills Summary and Pass from the findings.
func (r *Result) Finish() {
	r.Tool = "secmd"
	if r.Channels == nil {
		r.Channels = []string{}
	}
	if r.Findings == nil {
		r.Findings = []policy.Finding{}
	}
	r.Summary = Summary{}
	for _, f := range r.Findings {
		switch f.Severity {
		case policy.Error:
			r.Summary.Errors++
		case policy.Warning:
			r.Summary.Warnings++
		default:
			r.Summary.Info++
		}
	}
	r.Pass = r.Summary.Errors == 0 && !(r.Strict && r.Summary.Warnings > 0)
}

// Text writes the human readable report.
func Text(w io.Writer, r Result) {
	fmt.Fprintf(w, "secmd %s\n", r.Version)
	fmt.Fprintf(w, "repo:   %s\n", r.Path)
	if r.PolicyFile != "" {
		fmt.Fprintf(w, "policy: %s\n", r.PolicyFile)
	} else {
		fmt.Fprintf(w, "policy: (none)\n")
	}
	if len(r.Channels) > 0 {
		fmt.Fprintf(w, "channel: %s\n", strings.Join(r.Channels, ", "))
	}
	if r.PVR != "" {
		fmt.Fprintf(w, "pvr:    %s\n", r.PVR)
	}
	fmt.Fprintln(w)
	for _, f := range r.Findings {
		label := map[policy.Severity]string{policy.Error: "FAIL", policy.Warning: "WARN", policy.Info: "INFO"}[f.Severity]
		if r.Strict && f.Severity == policy.Warning {
			label = "FAIL"
		}
		loc := ""
		if f.Line > 0 {
			loc = fmt.Sprintf(" (line %d)", f.Line)
		}
		fmt.Fprintf(w, "%s  %s %s%s\n      %s\n", label, f.ID, f.Name, loc, f.Message)
	}
	if len(r.Findings) > 0 {
		fmt.Fprintln(w)
	}
	verdict := "PASS"
	if !r.Pass {
		verdict = "FAIL"
	}
	extra := ""
	if r.Strict {
		extra = ", strict"
	}
	fmt.Fprintf(w, "result: %s (%d error, %d warning, %d info%s)\n",
		verdict, r.Summary.Errors, r.Summary.Warnings, r.Summary.Info, extra)
}

// JSON writes the machine readable report.
func JSON(w io.Writer, r Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

type sarifMsg struct {
	Text string `json:"text"`
}
type sarifRule struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	ShortDescription sarifMsg `json:"shortDescription"`
	Help             sarifMsg `json:"help"`
	DefaultConfig    struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
}
type sarifResult struct {
	RuleID    string     `json:"ruleId"`
	RuleIndex int        `json:"ruleIndex"`
	Level     string     `json:"level"`
	Message   sarifMsg   `json:"message"`
	Locations []sarifLoc `json:"locations"`
}
type sarifLoc struct {
	Physical struct {
		Artifact struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

func level(s policy.Severity) string {
	switch s {
	case policy.Error:
		return "error"
	case policy.Warning:
		return "warning"
	}
	return "note"
}

// SARIF writes a SARIF 2.1.0 log. Findings without a file point at SECURITY.md,
// line 1, so code scanning has a location to show.
func SARIF(w io.Writer, r Result) error {
	rules := make([]sarifRule, 0, len(policy.Rules))
	index := map[string]int{}
	for i, pr := range policy.Rules {
		sr := sarifRule{ID: pr.ID, Name: pr.Name, ShortDescription: sarifMsg{pr.Short}, Help: sarifMsg{pr.Help}}
		sr.DefaultConfig.Level = level(pr.Severity)
		rules = append(rules, sr)
		index[pr.ID] = i
	}
	results := make([]sarifResult, 0, len(r.Findings))
	for _, f := range r.Findings {
		file, line := f.File, f.Line
		if file == "" {
			file = "SECURITY.md"
		}
		if line < 1 {
			line = 1
		}
		var loc sarifLoc
		loc.Physical.Artifact.URI = file
		loc.Physical.Region.StartLine = line
		results = append(results, sarifResult{
			RuleID: f.ID, RuleIndex: index[f.ID], Level: level(f.Severity),
			Message: sarifMsg{f.Message}, Locations: []sarifLoc{loc},
		})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name":           "secmd",
				"version":        r.Version,
				"informationUri": "https://github.com/ucsurf/secmd",
				"rules":          rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
