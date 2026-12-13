package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"syscall"

	"github.com/hangarbay/ranch/internal/config"
	"github.com/hangarbay/ranch/internal/policy"
	"github.com/hangarbay/ranch/internal/sandbox"
)

func main() {
	code, err := run(context.Background(), os.Args[1:], os.Stdout, os.Stderr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "ranch:", err)
	}
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr *os.File) (int, error) {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Fprintln(stdout, "Usage: ranch [--config PATH] [--workdir DIR] -- COMMAND [ARG ...]")
		return 0, nil
	}
	request, command, err := parseArgs(args)
	if err != nil {
		return 2, err
	}
	cfg, source, err := config.Load(config.Request{ExplicitPath: request.configPath, WorkingDirectory: request.workingDirectory})
	if err != nil {
		return 2, err
	}
	cfg.Runtime.ConfigSource = source
	cfg.Network.AllowedDomains = append(cfg.Network.AllowedDomains, request.allowedDomains...)
	if err := policy.CheckCommand(command, cfg.Commands); err != nil {
		return 126, err
	}
	runner, err := sandbox.New(cfg)
	if err != nil {
		return 125, err
	}
	defer runner.Close()
	wrapped, err := runner.Wrap(command, request.workingDirectory)
	if err != nil {
		return 125, err
	}
	signalCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd := exec.CommandContext(signalCtx, wrapped[0], wrapped[1:]...)
	cmd.Dir = request.workingDirectory
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.Stdin = os.Stdin
	cmd.Env = sandbox.Environment(os.Environ())

	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return cmd.Process.Signal(os.Interrupt)
	}
	if err := cmd.Start(); err != nil {
		return 125, fmt.Errorf("start sandboxed command: %w", err)
	}
	if err := cmd.Wait(); err != nil {
		if signalCtx.Err() != nil {
			return 130, nil
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode(), nil
		}
		return 125, fmt.Errorf("wait for sandboxed command: %w", err)
	}
	return 0, nil
}

type options struct {
	configPath       string
	workingDirectory string
	allowedDomains   []string
}

func parseArgs(args []string) (options, []string, error) {
	request := options{workingDirectory: "."}
	for index := 0; index < len(args); index++ {
		arg := args[index]
		switch arg {
		case "--":
			if index+1 >= len(args) {
				return request, nil, errors.New("expected a command after --")
			}
			return request, args[index+1:], nil
		case "--config":
			if index+1 >= len(args) {
				return request, nil, errors.New("--config requires a path")
			}
			index++
			request.configPath = args[index]
		case "--allow-domain":
			if index+1 >= len(args) {
				return request, nil, errors.New("--allow-domain requires a domain")
			}
			index++
			request.allowedDomains = append(request.allowedDomains, args[index])
		case "--workdir":
			if index+1 >= len(args) {
				return request, nil, errors.New("--workdir requires a directory")
			}
			index++
			request.workingDirectory = args[index]
		default:
			return request, nil, fmt.Errorf("unknown ranch option %q; command arguments must follow --", arg)
		}
	}
	return request, nil, errors.New("expected -- COMMAND [ARG ...]")
}
