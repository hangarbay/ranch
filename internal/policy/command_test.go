package policy

import (
	"strings"
	"testing"
)

func TestCheckCommand(t *testing.T) {
	useDefaults := false
	tests := []struct {
		name    string
		argv    []string
		config  CommandConfig
		wantErr string
	}{
		{name: "allows unrelated", argv: []string{"git", "status"}, config: CommandConfig{UseDefaults: &useDefaults}},
		{name: "denies prefix", argv: []string{"git", "push", "origin"}, config: CommandConfig{Deny: []string{"git push"}, UseDefaults: &useDefaults}, wantErr: "denied"},
		{name: "allow overrides deny", argv: []string{"git", "push", "origin", "docs"}, config: CommandConfig{Allow: []string{"git push origin docs"}, Deny: []string{"git push"}, UseDefaults: &useDefaults}},
		{name: "argument boundary", argv: []string{"git", "pushy"}, config: CommandConfig{Deny: []string{"git push"}, UseDefaults: &useDefaults}},
		{name: "default deny", argv: []string{"shutdown"}, config: CommandConfig{UseDefaults: boolPointer(true)}, wantErr: "denied"},
		{name: "empty", argv: nil, config: CommandConfig{}, wantErr: "empty"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := CheckCommand(test.argv, test.config)
			if test.wantErr == "" && err != nil {
				t.Fatal(err)
			}
			if test.wantErr != "" && (err == nil || !strings.Contains(err.Error(), test.wantErr)) {
				t.Fatalf("err = %v, want containing %q", err, test.wantErr)
			}
		})
	}
}

func boolPointer(value bool) *bool {
	return &value
}

func TestValidateRejectsUnsupportedNetworkAndArgvRuntime(t *testing.T) {
	cfg := Default()
	cfg.Network.AllowedDomains = []string{"registry.example"}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected unsupported live gate error")
	}
	cfg = Default()
	cfg.Commands.RuntimeExecPolicy = "argv"
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected unsupported argv runtime error")
	}
}
