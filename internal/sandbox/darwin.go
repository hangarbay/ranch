package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/hangarbay/ranch/internal/policy"
)

func newDarwinBackend(config policy.Config) (backend, error) {
	if len(config.Network.AllowedDomains) != 0 && !(len(config.Network.AllowedDomains) == 1 && config.Network.AllowedDomains[0] == "*") {
		return nil, fmt.Errorf("%w: network domain filtering requires the Ranch network gate", ErrUnavailable)
	}
	if len(config.Network.DeniedDomains) != 0 || config.Network.AllowLocalBinding || config.Network.AllowsLocalOutbound() || len(config.Network.AllowUnixSockets) != 0 || config.Network.AllowAllUnixSockets {
		return nil, fmt.Errorf("%w: requested network policy is not implemented by Seatbelt", ErrUnavailable)
	}
	if config.Devices.Mode == "host" || config.Devices.Mode == "minimal" || len(config.Devices.Allow) != 0 || config.Platform.AllowPty || config.Platform.WSLInterop != nil && *config.Platform.WSLInterop || len(config.Platform.MachLookup) != 0 || len(config.Platform.MachRegister) != 0 {
		return nil, fmt.Errorf("%w: requested device, PTY, Mach, or WSL policy is not implemented", ErrUnavailable)
	}
	if config.Commands.RuntimeExecPolicy == "argv" {
		return nil, fmt.Errorf("%w: argv-aware runtime command enforcement is not implemented", ErrUnavailable)
	}
	sandboxExec, err := exec.LookPath("sandbox-exec")
	if err != nil {
		return nil, fmt.Errorf("%w: sandbox-exec not found", ErrUnavailable)
	}
	return &darwinBackend{sandboxExec: sandboxExec}, nil
}

type darwinBackend struct {
	commandBackend
	sandboxExec string
}

func (b *darwinBackend) Wrap(argv []string, workdir string, config policy.Config) ([]string, error) {
	if !filepath.IsAbs(workdir) {
		return nil, fmt.Errorf("working directory must be absolute")
	}
	profile, err := seatbeltProfile(workdir, config)
	if err != nil {
		return nil, err
	}
	file, err := os.CreateTemp("", "ranch-seatbelt-*.sb")
	if err != nil {
		return nil, fmt.Errorf("create Seatbelt profile: %w", err)
	}
	b.profilePath = file.Name()
	if _, err := file.WriteString(profile); err != nil {
		_ = file.Close()
		_ = b.Close()
		return nil, fmt.Errorf("write Seatbelt profile: %w", err)
	}
	if err := file.Close(); err != nil {
		_ = b.Close()
		return nil, fmt.Errorf("close Seatbelt profile: %w", err)
	}
	return append([]string{b.sandboxExec, "-f", b.profilePath, "--"}, argv...), nil
}

func seatbeltProfile(workdir string, config policy.Config) (string, error) {
	if !filepath.IsAbs(workdir) || filepath.Clean(workdir) == "/" {
		return "", fmt.Errorf("working directory must be an absolute non-root path")
	}
	var rules []string
	add := func(operation, path string) error {
		if !filepath.IsAbs(path) || filepath.Clean(path) == "/" {
			return fmt.Errorf("filesystem path must be an absolute non-root path: %q", path)
		}
		rules = append(rules, fmt.Sprintf("(allow %s (subpath %s))", operation, strconv.Quote(filepath.Clean(path))))
		return nil
	}
	rules = append(rules, "(version 1)", "(deny default)", "(allow process-fork)", "(allow process-exec)", "(allow process-info*)", "(allow signal)", "(allow sysctl-read)", "(allow file-read-metadata)", `(allow file-read* (subpath "/System") (subpath "/usr/lib") (subpath "/usr/share") (subpath "/Library/Apple") (subpath "/dev"))`, `(allow file-write* (literal "/dev/null") (literal "/dev/zero"))`)
	if len(config.Network.AllowedDomains) == 1 && config.Network.AllowedDomains[0] == "*" {
		rules = append(rules, "(allow network*)")
	} else {
		rules = append(rules, "(deny network*)")
	}
	if !config.Filesystem.DefaultDenyRead {
		rules = append(rules, "(allow file-read*)")
	}
	if err := add("file-read*", workdir); err != nil {
		return "", err
	}
	if err := add("file-write*", workdir); err != nil {
		return "", err
	}
	for _, path := range config.Filesystem.AllowRead {
		if err := add("file-read*", path); err != nil {
			return "", err
		}
	}
	for _, path := range config.Filesystem.AllowWrite {
		if err := add("file-write*", path); err != nil {
			return "", err
		}
		if config.Filesystem.DefaultDenyRead {
			if err := add("file-read*", path); err != nil {
				return "", err
			}
		}
	}
	for _, path := range config.Filesystem.AllowExecute {
		if err := add("file-read*", path); err != nil {
			return "", err
		}
		if err := add("process-exec", path); err != nil {
			return "", err
		}
	}
	return strings.Join(rules, "\n") + "\n", nil
}
