package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadUsesPrecedenceAndDoesNotMerge(t *testing.T) {
	dir := t.TempDir()
	project := filepath.Join(dir, FileName)
	user := filepath.Join(t.TempDir(), FileName)
	if err := os.WriteFile(project, []byte(`{"network":{"allowed_domains":["*"],"denied_domains":["project.example"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(user, []byte(`{"network":{"allowed_domains":["*"],"denied_domains":["user.example"]}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", filepath.Dir(filepath.Dir(user)))
	cfg, source, err := Load(Request{WorkingDirectory: dir})
	if err != nil {
		t.Fatal(err)
	}
	if source != project {
		t.Fatalf("source = %q, want %q", source, project)
	}
	if len(cfg.Network.DeniedDomains) != 1 || cfg.Network.DeniedDomains[0] != "project.example" || len(cfg.Network.AllowedDomains) != 1 || cfg.Network.AllowedDomains[0] != "*" {
		t.Fatalf("project config was not used alone: %#v", cfg.Network.DeniedDomains)
	}
}

func TestLoadUsesRestrictiveDefault(t *testing.T) {
	cfg, source, err := Load(Request{WorkingDirectory: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if source != "built-in-default" {
		t.Fatalf("source = %q", source)
	}
	if len(cfg.Network.AllowedDomains) != 0 || cfg.Network.GreyZoneAction != "deny" {
		t.Fatalf("default network policy is not restrictive: %#v", cfg.Network)
	}
	if cfg.Commands.UseDefaults == nil || !*cfg.Commands.UseDefaults {
		t.Fatal("default command denials are not enabled")
	}
}

func TestDecodeRejectsUnknownFieldsAndNonStrictJSON(t *testing.T) {
	for _, input := range []string{
		`{"unknown":true}`,
		`{"network":{},}`,
		`{"network":{}} {"commands":{}}`,
		`// comment\n{"network":{}}`,
	} {
		t.Run(strings.ReplaceAll(input, "/", "slash"), func(t *testing.T) {
			if _, err := decode([]byte(input)); err == nil {
				t.Fatalf("decode(%q) succeeded", input)
			}
		})
	}
}

func TestExplicitMissingConfigFails(t *testing.T) {
	_, _, err := Load(Request{ExplicitPath: filepath.Join(t.TempDir(), "missing.json")})
	if err == nil || !strings.Contains(err.Error(), ErrNotFound.Error()) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
}
