package policy

import (
	"os"
	"path/filepath"
	"strings"
)

var DefaultReadablePaths = []string{
	"/bin", "/sbin", "/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", "/dev",
	"/System", "/Library", "/Applications", "/private/etc", "/private/var/db", "/private/var/run",
	"/opt", "/run", "/tmp", "/private/tmp", "/usr/local", "/opt/homebrew", "/nix", "/snap",
}

var DangerousFiles = []string{".gitconfig", ".gitmodules", ".bashrc", ".bash_profile", ".zshrc", ".zprofile", ".profile", ".ripgreprc", ".mcp.json"}
var DangerousDirectories = []string{".vscode", ".idea"}

func MandatoryDenyPaths(workspace string, allowGitConfig bool) []string {
	workspace = filepath.Clean(workspace)
	home, _ := os.UserHomeDir()
	var paths []string
	for _, name := range DangerousFiles {
		paths = append(paths, filepath.Join(workspace, name))
		if home != "" {
			paths = append(paths, filepath.Join(home, name))
		}
	}
	for _, name := range DangerousDirectories {
		paths = append(paths, filepath.Join(workspace, name))
	}
	paths = append(paths, filepath.Join(workspace, ".git", "hooks"))
	if !allowGitConfig {
		paths = append(paths, filepath.Join(workspace, ".git", "config"))
	}
	return paths
}

func DefaultWritePaths() []string {
	paths := []string{"/dev/stdout", "/dev/stderr", "/dev/null", "/dev/tty", "/dev/dtracehelper", "/dev/autofs_nowait", "/tmp/ranch", "/private/tmp/ranch"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths, filepath.Join(home, ".npm", "_logs"))
	}
	return paths
}

func isUnderPath(path, parent string) bool {
	rel, err := filepath.Rel(filepath.Clean(parent), filepath.Clean(path))
	return err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
