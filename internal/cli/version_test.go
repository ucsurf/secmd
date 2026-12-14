package cli

import "testing"

func TestResolveVersion(t *testing.T) {
	cases := []struct {
		injected, module, want string
	}{
		{"0.1.1-dev", "v0.1.1", "0.1.1"}, // go install ...@v0.1.1
		{"0.1.1-dev", "v0.2.0", "0.2.0"},
		{"0.1.1-dev", "(devel)", "0.1.1-dev"}, // local go build
		{"0.1.1-dev", "", "0.1.1-dev"},        // no build info
		{"0.1.1", "v0.1.0", "0.1.1"},          // ldflags wins
		{"0.1.1", "(devel)", "0.1.1"},
		{"", "v0.1.1", "0.1.1"},
		{"", "(devel)", "dev"},
		{"", "", "dev"},
	}
	for _, c := range cases {
		if got := resolveVersion(c.injected, c.module); got != c.want {
			t.Errorf("resolveVersion(%q, %q) = %q, want %q", c.injected, c.module, got, c.want)
		}
	}
}

func TestCurrentVersionNotEmpty(t *testing.T) {
	if currentVersion() == "" {
		t.Fatal("currentVersion returned empty string")
	}
}
