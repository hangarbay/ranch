package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/hangarbay/ranch/internal/policy"
)

func newLinuxBackend(config policy.Config) (backend, error) {
	if len(config.Network.AllowedDomains) > 0 || config.Network.GreyZoneAction == "proxy" || config.Network.AllowLocalBinding || config.Network.AllowsLocalOutbound() || len(config.Network.DeniedDomains) > 0 {
		return nil, fmt.Errorf("%w: requested network policy requires the Ranch network gate or local bridge, which is not implemented", ErrUnavailable)
	}
	if config.Devices.Mode != "" && config.Devices.Mode != "auto" || len(config.Devices.Allow) > 0 || config.Platform.AllowPty || config.Platform.WSLInterop != nil && *config.Platform.WSLInterop {
		return nil, fmt.Errorf("%w: requested device, PTY, or WSL policy is not implemented", ErrUnavailable)
	}
	if config.Commands.RuntimeExecPolicy == "argv" {
		return nil, fmt.Errorf("%w: argv-aware runtime command enforcement is not implemented", ErrUnavailable)
	}
	bwrap, err := exec.LookPath("bwrap")
	if err != nil {
		return nil, fmt.Errorf("%w: required executable bwrap was not found", ErrUnavailable)
	}
	if len(config.Filesystem.DenyRead) > 0 || len(config.Filesystem.DenyWrite) > 0 || config.Filesystem.StrictDenyRead && !config.Filesystem.DefaultDenyRead {
		return nil, fmt.Errorf("%w: Linux path-specific filesystem deny rules are not implemented", ErrUnavailable)
	}
	return &linuxBackend{bwrap: bwrap}, nil
}

type linuxBackend struct {
	commandBackend
	bwrap string
}

func (b *linuxBackend) Wrap(argv []string, workdir string, config policy.Config) ([]string, error) {
	if !filepath.IsAbs(workdir) {
		return nil, fmt.Errorf("working directory must be absolute")
	}
	args := []string{"--die-with-parent", "--new-session", "--unshare-all"}
	if config.Filesystem.DefaultDenyRead {
		if !config.Filesystem.StrictDenyRead {
			for _, path := range []string{"/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc", "/opt", "/var/lib", "/var/cache"} {
				if _, statErr := os.Stat(path); statErr == nil {
					args = append(args, "--ro-bind", path, path)
				}
			}
		}
	} else {
		args = append(args, "--ro-bind", "/", "/")
	}
	if !filepath.IsAbs(workdir) || workdir == "/" {
		return nil, fmt.Errorf("working directory must be an absolute non-root path")
	}
	args = append(args, "--dir", workdir, "--bind", workdir, workdir)
	for _, path := range config.Filesystem.AllowWrite {
		if !filepath.IsAbs(path) || path == "/" {
			return nil, fmt.Errorf("writable path must be an absolute non-root path: %q", path)
		}
		args = append(args, "--bind", path, path)
	}
	for _, path := range config.Filesystem.AllowExecute {
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("executable path must be absolute: %q", path)
		}
		if config.Filesystem.DefaultDenyRead {
			args = append(args, "--ro-bind", path, path)
		}
	}
	for _, path := range config.Filesystem.AllowRead {
		if !filepath.IsAbs(path) {
			return nil, fmt.Errorf("readable path must be absolute: %q", path)
		}
		if config.Filesystem.DefaultDenyRead {
			args = append(args, "--ro-bind", path, path)
		}
	}
	args = append(args, "--chdir", workdir, "--")
	args = append(args, argv...)
	return append([]string{b.bwrap}, args...), nil
}
