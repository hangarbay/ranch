# ranch

Ranch is a command runner for untrusted or semi-trusted tools. It owns its configuration and sandbox policy; it does not depend on another sandbox project's runtime or configuration.

The initial raw CLI accepts a command as argv after `--`:

```sh
ranch --workdir . -- command arg1 arg2
```

Configuration uses strict JSON. Ranch checks `--config PATH`, then the nearest `ranch.json` or `.ranch.json` from the working directory upward, then `$XDG_CONFIG_HOME/ranch/ranch.json` (or `~/.config/ranch/ranch.json`). The first existing source is used as a whole. Without a file, a restrictive built-in default applies.

The current platform backend enables execution only for policy combinations implemented by Ranch. Unsupported or incomplete protections are rejected before the child starts. Linux currently requires `bwrap`. The macOS backend uses Seatbelt through `sandbox-exec`. Reviewable live network approval and the TUI are later milestones.

Build and test with `make test`, `make vet`, or run the CLI with `make run`.
