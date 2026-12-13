package sandbox

import (
	"os"
	"strings"
	"testing"

	"github.com/hangarbay/ranch/internal/policy"
)

func TestSeatbeltProfileEnforcesDefaultPolicy(t *testing.T) {
	profile, err := seatbeltProfile("/workspace/project", policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"(deny default)", "(deny network*)", "(allow file-write* (subpath \"/workspace/project\"))", "(allow file-read-metadata)"} {
		if !strings.Contains(profile, rule) {
			t.Errorf("profile missing %q: %s", rule, profile)
		}
	}
}

func TestSeatbeltProfileWildcardNetworkAndFilesystemTiers(t *testing.T) {
	config := policy.Default()
	config.Network.AllowedDomains = []string{"*"}
	config.Filesystem.DefaultDenyRead = true
	config.Filesystem.AllowRead = []string{"/input"}
	config.Filesystem.AllowWrite = []string{"/output"}
	config.Filesystem.AllowExecute = []string{"/tools/run"}
	profile, err := seatbeltProfile("/workspace/project", config)
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range []string{"(allow network*)", "(allow file-read* (subpath \"/input\"))", "(allow file-write* (subpath \"/output\"))", "(allow file-read* (subpath \"/output\"))", "(allow process-exec (subpath \"/tools/run\"))"} {
		if !strings.Contains(profile, rule) {
			t.Errorf("profile missing %q", rule)
		}
	}
}

func TestSeatbeltProfileRejectsUnsupportedPolicies(t *testing.T) {
	cases := []struct {
		name      string
		configure func(*policy.Config)
	}{
		{"domain gate", func(c *policy.Config) { c.Network.AllowedDomains = []string{"example.com"} }},
		{"local binding", func(c *policy.Config) { c.Network.AllowLocalBinding = true }},
		{"unix socket", func(c *policy.Config) { c.Network.AllowUnixSockets = []string{"/tmp/socket"} }},
		{"mach lookup", func(c *policy.Config) { c.Platform.MachLookup = []string{"com.example"} }},
		{"pty", func(c *policy.Config) { c.Platform.AllowPty = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := policy.Default()
			tc.configure(&c)
			if _, err := newDarwinBackend(c); err == nil {
				t.Fatal("expected unsupported policy error")
			}
		})
	}
}

func TestDarwinWrapUsesSandboxExecArgv(t *testing.T) {
	b := &darwinBackend{sandboxExec: "/test/sandbox-exec"}
	argv, err := b.Wrap([]string{"echo", "a b"}, "/workspace/project", policy.Default())
	if err != nil {
		t.Fatal(err)
	}
	if len(argv) != 6 || argv[0] != "/test/sandbox-exec" || argv[1] != "-f" || argv[2] != b.profilePath || argv[3] != "--" || argv[4] != "echo" || argv[5] != "a b" {
		t.Fatalf("unexpected wrapped argv: %#v", argv)
	}
	contents, err := os.ReadFile(b.profilePath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(contents), "(deny network*)") {
		t.Fatal("profile was not written")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.profilePath); !os.IsNotExist(err) {
		t.Fatal("profile was not removed")
	}
}
