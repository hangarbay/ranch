package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/hangarbay/ranch/internal/policy"
)

var ErrUnsupported = errors.New("sandboxing is unsupported on this platform")
var ErrUnavailable = errors.New("required sandbox enforcement is unavailable")

type Runner struct {
	config  policy.Config
	backend backend
	command []string
	workdir string
}

func New(config policy.Config) (*Runner, error) {
	if err := config.Validate(); err != nil {
		return nil, fmt.Errorf("validate sandbox policy: %w", err)
	}
	return &Runner{config: config}, nil
}

func (r *Runner) Wrap(argv []string, workingDirectory string) ([]string, error) {
	if r.backend != nil {
		return nil, errors.New("sandbox runner is already initialized")
	}
	if len(argv) == 0 {
		return nil, errors.New("command is empty")
	}
	absoluteWorkingDirectory, err := filepath.Abs(workingDirectory)
	if err != nil {
		return nil, fmt.Errorf("resolve working directory: %w", err)
	}
	selected, err := newBackend(r.config)
	if err != nil {
		return nil, err
	}
	wrapped, err := selected.Wrap(argv, absoluteWorkingDirectory, r.config)
	if err != nil {
		_ = selected.Close()
		return nil, err
	}
	r.backend = selected
	r.command = append([]string(nil), wrapped...)
	r.workdir = absoluteWorkingDirectory
	return wrapped, nil
}

func (r *Runner) Close() error {
	if r == nil || r.backend == nil {
		return nil
	}
	err := r.backend.Close()
	r.backend = nil
	r.command = nil
	return err
}

func Environment(source []string) []string {
	result := make([]string, 0, len(source))
	for _, entry := range source {
		key, _, ok := strings.Cut(entry, "=")
		if !ok || strings.HasPrefix(key, "LD_") || strings.HasPrefix(key, "DYLD_") {
			continue
		}
		result = append(result, entry)
	}
	return result
}

type backend interface {
	Wrap([]string, string, policy.Config) ([]string, error)
	Close() error
}

func newBackend(config policy.Config) (backend, error) {
	switch runtime.GOOS {
	case "darwin":
		return newDarwinBackend(config)
	case "linux":
		return newLinuxBackend(config)
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupported, runtime.GOOS)
	}
}

type commandBackend struct {
	profilePath string
}

func (b *commandBackend) Close() error {
	if b.profilePath == "" {
		return nil
	}
	err := os.Remove(b.profilePath)
	b.profilePath = ""
	return err
}
