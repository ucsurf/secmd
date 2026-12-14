// Package pvr asks GitHub whether private vulnerability reporting is enabled.
//
// It makes one HTTPS GET to api.github.com. A token is sent only when the
// caller supplies one, and only over https. The token is never part of any
// returned text.
package pvr

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// Status of private vulnerability reporting.
type Status int

// Status values.
const (
	Unknown Status = iota
	Enabled
	Disabled
)

// Result of a check. Detail is safe to print.
type Result struct {
	Status Status
	Detail string
}

// Client calls the GitHub REST API.
type Client struct {
	BaseURL string
	HTTP    *http.Client
	Token   string
}

// New returns a client for api.github.com. An empty token means unauthenticated.
func New(token string) *Client {
	return &Client{
		BaseURL: "https://api.github.com",
		Token:   token,
		HTTP: &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

var repoRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

// ValidRepo reports whether s looks like owner/repo.
func ValidRepo(s string) bool {
	return repoRe.MatchString(s) && !strings.Contains(s, "..")
}

// Check asks whether private vulnerability reporting is enabled for owner/repo.
func (c *Client) Check(ctx context.Context, repo string) Result {
	if !ValidRepo(repo) {
		return Result{Unknown, "repository must look like owner/repo"}
	}
	url := strings.TrimRight(c.BaseURL, "/") + "/repos/" + repo + "/private-vulnerability-reporting"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Result{Unknown, "could not build request"}
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "secmd")
	if c.Token != "" && strings.HasPrefix(url, "https://") {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return Result{Unknown, "request to GitHub failed"}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		hint := ""
		if c.Token == "" && (resp.StatusCode == 401 || resp.StatusCode == 403 || resp.StatusCode == 404) {
			hint = "; the endpoint may need a token with repository access"
		}
		return Result{Unknown, fmt.Sprintf("GitHub answered HTTP %d%s", resp.StatusCode, hint)}
	}
	var v struct {
		Enabled *bool `json:"enabled"`
	}
	if err := json.Unmarshal(body, &v); err != nil || v.Enabled == nil {
		return Result{Unknown, "unexpected answer from GitHub"}
	}
	if *v.Enabled {
		return Result{Enabled, "private vulnerability reporting is enabled"}
	}
	return Result{Disabled, "private vulnerability reporting is disabled"}
}
