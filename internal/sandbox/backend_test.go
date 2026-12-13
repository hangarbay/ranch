package sandbox

import (
	"reflect"
	"strings"
	"testing"

	"github.com/hangarbay/ranch/internal/policy"
)

func TestLinuxBackendWrapPreservesArguments(t *testing.T) {
	config := policy.Default()
	backend := &linuxBackend{bwrap: "/usr/bin/bwrap"}
	argv := []string{"/bin/echo", "two words", "$(not-a-shell)"}
	got, err := backend.Wrap(argv, "/workspace/project", config)
	if err != nil {
		t.Fatal(err)
	}
	wantSuffix := []string{"--bind", "/workspace/project", "/workspace/project", "--chdir", "/workspace/project", "--", "/bin/echo", "two words", "$(not-a-shell)"}
	if !reflect.DeepEqual(got[len(got)-len(wantSuffix):], wantSuffix) {
		t.Fatalf("wrapped command suffix = %#v", got[len(got)-len(wantSuffix):])
	}
	if !containsArgs(got, "--ro-bind", "/", "/") {
		t.Fatal("default mode must bind root read-only")
	}
}

func TestLinuxBackendDefaultDenyReadMountPlan(t *testing.T) {
	config := policy.Default()
	config.Filesystem.DefaultDenyRead = true
	config.Filesystem.AllowRead = []string{"/workspace/data"}
	config.Filesystem.AllowExecute = []string{"/opt/tool"}
	got, err := (&linuxBackend{bwrap: "/usr/bin/bwrap"}).Wrap([]string{"tool"}, "/workspace/project", config)
	if err != nil {
		t.Fatal(err)
	}
	if containsArgs(got, "--ro-bind", "/", "/") {
		t.Fatal("default-deny-read must not bind the host root")
	}
	for _, mount := range [][3]string{{"--ro-bind", "/workspace/data", "/workspace/data"}, {"--ro-bind", "/opt/tool", "/opt/tool"}} {
		if !containsArgs(got, mount[0], mount[1], mount[2]) {
			t.Errorf("missing allowlist mount %#v in %#v", mount, got)
		}
	}
	for _, path := range []string{"/usr", "/etc", "/proc", "/dev", "/tmp"} {
		if !containsArgs(got, "--ro-bind", path, path) && path != "/proc" && path != "/dev" && path != "/tmp" {
			t.Errorf("missing useful system mount %s", path)
		}
	}
}

func TestLinuxBackendStrictDefaultDenyReadOmitsSystemPaths(t *testing.T) {
	config := policy.Default()
	config.Filesystem.DefaultDenyRead = true
	config.Filesystem.StrictDenyRead = true
	got, err := (&linuxBackend{bwrap: "/usr/bin/bwrap"}).Wrap([]string{"tool"}, "/workspace/project", config)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/usr", "/etc", "/opt", "/run"} {
		if containsArgs(got, "--ro-bind", path, path) {
			t.Errorf("strict mode unexpectedly exposes %s", path)
		}
	}
}

func TestLinuxBackendRejectsUnimplementedFilesystemDenies(t *testing.T) {
	for _, mutate := range []func(*policy.Config){
		func(c *policy.Config) { c.Filesystem.DenyRead = []string{"/secret"} },
		func(c *policy.Config) { c.Filesystem.DenyWrite = []string{"/secret"} },
	} {
		config := policy.Default()
		mutate(&config)
		if _, err := newLinuxBackend(config); err == nil || !strings.Contains(err.Error(), "unavailable") {
			t.Fatalf("newLinuxBackend error = %v, want unavailable", err)
		}
	}
}

func TestLinuxBackendRejectsUnimplementedDevices(t *testing.T) {
	config := policy.Default()
	config.Devices.Mode = "minimal"
	if _, err := newLinuxBackend(config); err == nil || !strings.Contains(err.Error(), "unavailable") {
		t.Fatalf("newLinuxBackend error = %v, want unavailable", err)
	}
}

func containsArgs(args []string, a, b, c string) bool {
	for i := 0; i+2 < len(args); i++ {
		if args[i] == a && args[i+1] == b && args[i+2] == c {
			return true
		}
	}
	return false
}
