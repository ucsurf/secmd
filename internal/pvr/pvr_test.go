package pvr

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const fakeToken = "fake-token-for-tests-only"

func server(t *testing.T, status int, body string, seen *http.Header) *Client {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen != nil {
			*seen = r.Header.Clone()
		}
		if r.URL.Path != "/repos/o/r/private-vulnerability-reporting" {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c := New("")
	c.BaseURL = srv.URL
	c.HTTP = srv.Client()
	c.HTTP.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return c
}

func TestEnabledDisabled(t *testing.T) {
	if r := server(t, 200, `{"enabled":true}`, nil).Check(context.Background(), "o/r"); r.Status != Enabled {
		t.Errorf("got %+v", r)
	}
	if r := server(t, 200, `{"enabled":false}`, nil).Check(context.Background(), "o/r"); r.Status != Disabled {
		t.Errorf("got %+v", r)
	}
}

func TestUnknownCases(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
	}{{404, "{}"}, {403, "{}"}, {500, ""}, {200, "not json"}, {200, "{}"}} {
		if r := server(t, tc.status, tc.body, nil).Check(context.Background(), "o/r"); r.Status != Unknown {
			t.Errorf("%d %q: got %+v", tc.status, tc.body, r)
		}
	}
}

func TestNoTokenNoAuthHeader(t *testing.T) {
	var h http.Header
	server(t, 200, `{"enabled":true}`, &h).Check(context.Background(), "o/r")
	if h.Get("Authorization") != "" {
		t.Fatal("Authorization header sent without a token")
	}
}

func TestTokenSentButNeverReturned(t *testing.T) {
	var h http.Header
	c := server(t, 404, "{}", &h)
	c.Token = fakeToken
	r := c.Check(context.Background(), "o/r")
	if h.Get("Authorization") != "Bearer "+fakeToken {
		t.Fatal("token was not sent over https")
	}
	if strings.Contains(r.Detail, fakeToken) {
		t.Fatal("token leaked into Detail")
	}
}

func TestTokenNotSentOverPlainHTTP(t *testing.T) {
	var h http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h = r.Header.Clone()
		w.Write([]byte(`{"enabled":true}`))
	}))
	defer srv.Close()
	c := New(fakeToken)
	c.BaseURL = srv.URL
	c.Check(context.Background(), "o/r")
	if h.Get("Authorization") != "" {
		t.Fatal("token sent over plain http")
	}
}

func TestRedirectNotFollowed(t *testing.T) {
	hit := false
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hit = true
		w.Write([]byte(`{"enabled":true}`))
	}))
	defer other.Close()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/x", http.StatusFound)
	}))
	defer srv.Close()
	c := New(fakeToken)
	c.BaseURL = srv.URL
	c.HTTP = srv.Client()
	c.HTTP.CheckRedirect = New("").HTTP.CheckRedirect
	if r := c.Check(context.Background(), "o/r"); r.Status != Unknown || hit {
		t.Fatalf("redirect followed: %+v hit=%v", r, hit)
	}
}

func TestValidRepo(t *testing.T) {
	for _, ok := range []string{"o/r", "ucsurf/secmd", "a.b/c_d-e"} {
		if !ValidRepo(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "o", "o/r/x", "../x", "o/..", "o/r?x=1", "o /r", "https://github.com/o/r"} {
		if ValidRepo(bad) {
			t.Errorf("%q should be invalid", bad)
		}
	}
}
