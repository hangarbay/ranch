package sandbox

import (
	"reflect"
	"testing"

	"github.com/hangarbay/ranch/internal/policy"
)

func TestNewRejectsUnknownNetworkPolicyBeforeBackend(t *testing.T) {
	config := policy.Default()
	config.Network.AllowedDomains = []string{"registry.example"}
	if _, err := New(config); err == nil {
		t.Fatal("expected unsupported live network policy")
	}
}

func TestEnvironmentStripsLibraryInjection(t *testing.T) {
	input := []string{"PATH=/bin", "LD_PRELOAD=/tmp/x.so", "DYLD_INSERT_LIBRARIES=/tmp/y.dylib", "HOME=/tmp"}
	want := []string{"PATH=/bin", "HOME=/tmp"}
	if got := Environment(input); !reflect.DeepEqual(got, want) {
		t.Fatalf("Environment() = %#v, want %#v", got, want)
	}
}
