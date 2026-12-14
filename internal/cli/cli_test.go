package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ucsurf/secmd/internal/pvr"
)

func td(name string) string { return filepath.Join("..", "..", "testdata", name) }

func run(args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := Run(args, &out, &errb, func(string) string { return "" })
	return code, out.String(), errb.String()
}

func TestExitCodes(t *testing.T) {
	cases := []struct {
		args []string
		want int
	}{
		{[]string{td("good")}, 0},
		{[]string{td("good-github-dir")}, 0},
		{[]string{td("missing")}, 1},
		{[]string{td("public-issue-only")}, 1},
		{[]string{td("no-contact")}, 1},
		{[]string{td("channel-only")}, 0},             // warnings only
		{[]string{"--strict", td("channel-only")}, 1}, // warnings become failures
		{[]string{td("channel-only"), "--strict"}, 1}, // flag after the path
		{[]string{"--strict", td("good")}, 0},
		{[]string{"/definitely/not/here"}, 2},
		{[]string{"--format", "yaml", td("good")}, 2},
		{[]string{"--check-pvr", "not a repo", td("good")}, 2},
		{[]string{td("good"), td("missing")}, 2},
		{[]string{"--nope"}, 2},
		{[]string{"--version"}, 0},
	}
	for _, c := range cases {
		if got, _, _ := run(c.args...); got != c.want {
			t.Errorf("secmd %v: exit %d, want %d", c.args, got, c.want)
		}
	}
}

func TestTextOutput(t *testing.T) {
	_, out, _ := run(td("public-issue-only"))
	for _, want := range []string{"policy: SECURITY.md", "FAIL  SM003 public-issue-only (line 9)", "result: FAIL (1 error, 0 warning, 0 info)"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q:\n%s", want, out)
		}
	}
	_, out, _ = run(td("good-docs-dir"))
	if !strings.Contains(out, "policy: docs/SECURITY.md") || !strings.Contains(out, "result: PASS") {
		t.Errorf("unexpected output:\n%s", out)
	}
}

func TestJSONOutput(t *testing.T) {
	for _, args := range [][]string{{"--json", td("no-contact")}, {"--format", "json", td("no-contact")}} {
		code, out, _ := run(args...)
		if code != 1 {
			t.Fatalf("exit %d", code)
		}
		var v struct {
			Tool     string `json:"tool"`
			Pass     bool   `json:"pass"`
			Channels []string
			Findings []struct{ ID, Severity string }
			Summary  struct{ Errors, Warnings int }
		}
		if err := json.Unmarshal([]byte(out), &v); err != nil {
			t.Fatalf("bad json: %v\n%s", err, out)
		}
		if v.Tool != "secmd" || v.Pass || len(v.Findings) != 1 || v.Findings[0].ID != "SM002" || v.Summary.Errors != 1 {
			t.Errorf("unexpected json: %+v", v)
		}
		if v.Channels == nil {
			t.Error("channels must be [] not null")
		}
	}
	_, out, _ := run("--json", td("good"))
	if !strings.Contains(out, `"findings": []`) {
		t.Errorf("clean run should print an empty findings array:\n%s", out)
	}
}

func TestSARIFOutput(t *testing.T) {
	code, out, _ := run("--format", "sarif", td("public-issue-only"))
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	var v struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Name  string
					Rules []struct {
						ID string `json:"id"`
					}
				}
			}
			Results []struct {
				RuleID    string `json:"ruleId"`
				RuleIndex int    `json:"ruleIndex"`
				Level     string
				Locations []struct {
					PhysicalLocation struct {
						ArtifactLocation struct {
							URI string `json:"uri"`
						}
						Region struct {
							StartLine int `json:"startLine"`
						}
					}
				}
			}
		}
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatalf("bad sarif: %v\n%s", err, out)
	}
	if v.Version != "2.1.0" || len(v.Runs) != 1 || v.Runs[0].Tool.Driver.Name != "secmd" {
		t.Fatalf("bad envelope: %+v", v)
	}
	r := v.Runs[0].Results
	if len(r) != 1 || r[0].RuleID != "SM003" || r[0].Level != "error" {
		t.Fatalf("results: %+v", r)
	}
	if v.Runs[0].Tool.Driver.Rules[r[0].RuleIndex].ID != "SM003" {
		t.Error("ruleIndex does not point at SM003")
	}
	loc := r[0].Locations[0].PhysicalLocation
	if loc.ArtifactLocation.URI != "SECURITY.md" || loc.Region.StartLine != 9 {
		t.Errorf("location: %+v", loc)
	}
	// missing policy still gets a location
	_, out, _ = run("--format", "sarif", td("missing"))
	if !strings.Contains(out, `"uri": "SECURITY.md"`) || !strings.Contains(out, `"startLine": 1`) {
		t.Errorf("missing-policy SARIF lacks a location:\n%s", out)
	}
	// clean run has an empty results array
	_, out, _ = run("--format", "sarif", td("good"))
	if !strings.Contains(out, `"results": []`) {
		t.Errorf("clean SARIF should have empty results:\n%s", out)
	}
}

func fakePVR(t *testing.T, status int, body string) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	old := NewPVRClient
	NewPVRClient = func(token string) *pvr.Client {
		c := pvr.New(token)
		c.BaseURL = srv.URL
		c.HTTP = srv.Client()
		return c
	}
	t.Cleanup(func() { srv.Close(); NewPVRClient = old })
}

func TestCheckPVR(t *testing.T) {
	fakePVR(t, 200, `{"enabled":false}`)
	code, out, _ := run("--check-pvr", "o/r", td("good"))
	if code != 0 || !strings.Contains(out, "SM006") {
		t.Errorf("disabled PVR is a warning: exit %d\n%s", code, out)
	}
	if code, _, _ := run("--strict", "--check-pvr", "o/r", td("good")); code != 1 {
		t.Errorf("--strict should fail on disabled PVR, got %d", code)
	}
}

func TestCheckPVREnabledAndUnknown(t *testing.T) {
	fakePVR(t, 200, `{"enabled":true}`)
	code, out, _ := run("--check-pvr", "o/r", td("good"))
	if code != 0 || strings.Contains(out, "SM006") || strings.Contains(out, "SM007") {
		t.Errorf("enabled PVR should add nothing: exit %d\n%s", code, out)
	}
	fakePVR(t, 404, "{}")
	code, out, _ = run("--strict", "--check-pvr", "o/r", td("good"))
	if code != 0 || !strings.Contains(out, "SM007") {
		t.Errorf("unknown PVR is info only, even with --strict: exit %d\n%s", code, out)
	}
}

func TestSelfPolicyPassesStrict(t *testing.T) {
	root := filepath.Join("..", "..")
	if code, out, _ := run("--strict", root); code != 0 {
		t.Fatalf("secmd's own SECURITY.md must pass --strict:\n%s", out)
	}
}

func TestNoNetworkWithoutFlag(t *testing.T) {
	old := NewPVRClient
	NewPVRClient = func(string) *pvr.Client { t.Error("PVR client built without --check-pvr"); return pvr.New("") }
	defer func() { NewPVRClient = old }()
	run(td("good"))
	_ = context.Background()
}

func TestTokenNeverPrinted(t *testing.T) {
	const tok = "fake-token-for-tests-only"
	fakePVR(t, 403, "{}")
	var out, errb bytes.Buffer
	Run([]string{"--check-pvr", "o/r", "--format", "json", td("good")}, &out, &errb, func(k string) string {
		if k == "GITHUB_TOKEN" {
			return tok
		}
		return ""
	})
	if strings.Contains(out.String(), tok) || strings.Contains(errb.String(), tok) {
		t.Fatal("token leaked into output")
	}
}
