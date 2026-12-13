package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/hangarbay/ranch/internal/policy"
)

const FileName = "ranch.json"
const legacyFileName = ".ranch.json"

var ErrNotFound = errors.New("ranch configuration not found")

func Load(request Request) (policy.Config, string, error) {
	workingDirectory := request.WorkingDirectory
	if workingDirectory == "" {
		var err error
		workingDirectory, err = os.Getwd()
		if err != nil {
			return policy.Config{}, "", fmt.Errorf("get working directory: %w", err)
		}
	}
	workingDirectory, err := filepath.Abs(workingDirectory)
	if err != nil {
		return policy.Config{}, "", fmt.Errorf("resolve working directory: %w", err)
	}
	paths, err := candidatePaths(request.ExplicitPath, workingDirectory)
	if err != nil {
		return policy.Config{}, "", err
	}
	for _, path := range paths {
		if request.ExplicitPath == "" {
			info, err := os.Lstat(path)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return policy.Config{}, "", fmt.Errorf("inspect config %q: %w", path, err)
			}
			if !info.Mode().IsRegular() {
				return policy.Config{}, "", fmt.Errorf("config %q is not a regular file", path)
			}
		}
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return policy.Config{}, "", fmt.Errorf("read config %q: %w", path, err)
		}
		cfg, err := decode(data)
		if err != nil {
			return policy.Config{}, "", fmt.Errorf("decode config %q: %w", path, err)
		}
		if err := cfg.Validate(); err != nil {
			return policy.Config{}, "", fmt.Errorf("validate config %q: %w", path, err)
		}
		cfg.Runtime.ConfigSource = path
		return cfg, path, nil
	}
	if request.ExplicitPath != "" {
		return policy.Config{}, "", fmt.Errorf("explicit config %q: %w", request.ExplicitPath, ErrNotFound)
	}
	return policy.Default(), "built-in-default", nil
}

type Request struct {
	ExplicitPath     string
	WorkingDirectory string
}

func candidatePaths(explicitPath, workingDirectory string) ([]string, error) {
	if explicitPath != "" {
		path, err := filepath.Abs(expandHome(explicitPath))
		if err != nil {
			return nil, fmt.Errorf("resolve explicit config path: %w", err)
		}
		return []string{path}, nil
	}
	var paths []string
	for dir := workingDirectory; ; dir = filepath.Dir(dir) {
		paths = append(paths, filepath.Join(dir, FileName))
		if dir == workingDirectory {
			paths = append(paths, filepath.Join(dir, legacyFileName))
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		if !filepath.IsAbs(xdg) {
			return nil, fmt.Errorf("XDG_CONFIG_HOME must be absolute: %q", xdg)
		}
		paths = append(paths, filepath.Join(xdg, "ranch", FileName))
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		paths = append(paths, filepath.Join(home, ".config", "ranch", FileName))
	}
	return paths, nil
}

func decode(data []byte) (policy.Config, error) {
	var cfg policy.Config
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return policy.Config{}, err
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		if err == nil {
			return policy.Config{}, errors.New("multiple JSON values")
		}
		return policy.Config{}, err
	}
	cfg.ApplyDefaults()
	return cfg, nil
}

func expandHome(path string) string {
	if path == "~" {
		home, _ := os.UserHomeDir()
		return home
	}
	if strings.HasPrefix(path, "~/") {
		home, _ := os.UserHomeDir()
		return filepath.Join(home, strings.TrimPrefix(path, "~/"))
	}
	return path
}
