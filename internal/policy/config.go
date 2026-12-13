package policy

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"path/filepath"
	"strings"
)

type GreyZoneAction string
type RuntimeExecPolicy string
type DeviceMode string

type Config struct {
	Network    NetworkConfig    `json:"network"`
	Filesystem FilesystemConfig `json:"filesystem"`
	Commands   CommandConfig    `json:"commands"`
	SSH        SSHConfig        `json:"ssh"`
	Devices    DeviceConfig     `json:"devices"`
	Platform   PlatformConfig   `json:"platform"`
	Runtime    RuntimeConfig    `json:"runtime"`
}

type NetworkConfig struct {
	AllowedDomains      []string       `json:"allowed_domains"`
	DeniedDomains       []string       `json:"denied_domains"`
	AllowUnixSockets    []string       `json:"allow_unix_sockets"`
	AllowAllUnixSockets bool           `json:"allow_all_unix_sockets"`
	AllowLocalBinding   bool           `json:"allow_local_binding"`
	AllowLocalOutbound  *bool          `json:"allow_local_outbound"`
	LocalOutboundPorts  []int          `json:"local_outbound_ports"`
	UpstreamHTTPProxy   string         `json:"upstream_http_proxy"`
	GreyZoneAction      GreyZoneAction `json:"grey_zone_action"`
}

type FilesystemConfig struct {
	AllowExecute    []string `json:"allow_execute"`
	AllowRead       []string `json:"allow_read"`
	AllowWrite      []string `json:"allow_write"`
	DenyRead        []string `json:"deny_read"`
	DenyWrite       []string `json:"deny_write"`
	DefaultDenyRead bool     `json:"default_deny_read"`
	StrictDenyRead  bool     `json:"strict_deny_read"`
	AllowGitConfig  bool     `json:"allow_git_config"`
}

type CommandConfig struct {
	Allow             []string          `json:"allow"`
	Deny              []string          `json:"deny"`
	UseDefaults       *bool             `json:"use_defaults"`
	RuntimeExecPolicy RuntimeExecPolicy `json:"runtime_exec_policy"`
}

type SSHConfig struct {
	AllowedHosts     []string `json:"allowed_hosts"`
	DeniedHosts      []string `json:"denied_hosts"`
	AllowedCommands  []string `json:"allowed_commands"`
	DeniedCommands   []string `json:"denied_commands"`
	AllowAllCommands bool     `json:"allow_all_commands"`
	InheritDeny      bool     `json:"inherit_command_denies"`
}

type DeviceConfig struct {
	Mode  DeviceMode `json:"mode"`
	Allow []string   `json:"allowed_paths"`
}

type PlatformConfig struct {
	MachLookup   []string `json:"macos_mach_lookup"`
	MachRegister []string `json:"macos_mach_register"`
	AllowPty     bool     `json:"allow_pty"`
	WSLInterop   *bool    `json:"wsl_interop"`
}

type RuntimeConfig struct {
	Debug          bool   `json:"debug"`
	Monitor        bool   `json:"monitor_violations"`
	ExposePorts    []int  `json:"expose_ports"`
	ExecutionModel string `json:"execution_model"`
	ConfigSource   string `json:"-"`
}

var defaultDeniedCommands = []string{
	"shutdown", "reboot", "halt", "poweroff", "init 0", "init 6", "insmod", "rmmod", "modprobe", "kexec", "mkfs", "fdisk", "parted", "dd if=", "chroot", "unshare", "nsenter",
}

func Default() Config {
	return Config{
		Network:  NetworkConfig{GreyZoneAction: "deny"},
		Commands: CommandConfig{UseDefaults: boolPtr(true), RuntimeExecPolicy: "path"},
		Devices:  DeviceConfig{Mode: "auto"},
	}
}

func boolPtr(value bool) *bool {
	return &value
}

func (c *Config) ApplyDefaults() {
	if c.Network.GreyZoneAction == "" {
		c.Network.GreyZoneAction = "deny"
	}
	if c.Commands.UseDefaults == nil {
		useDefaults := true
		c.Commands.UseDefaults = &useDefaults
	}
	if c.Commands.RuntimeExecPolicy == "" {
		c.Commands.RuntimeExecPolicy = "path"
	}
	if c.Devices.Mode == "" {
		c.Devices.Mode = "auto"
	}
}

func (c Config) Validate() error {
	if c.Network.GreyZoneAction != "deny" && c.Network.GreyZoneAction != "proxy" {
		return fmt.Errorf("network.grey_zone_action must be deny or proxy")
	}
	if c.Commands.RuntimeExecPolicy != "path" && c.Commands.RuntimeExecPolicy != "argv" {
		return errors.New("commands.runtime_exec_policy must be path or argv")
	}
	if c.Devices.Mode != "auto" && c.Devices.Mode != "minimal" && c.Devices.Mode != "host" {
		return errors.New("devices.mode must be auto, minimal, or host")
	}
	for _, pattern := range append(append([]string{}, c.Network.AllowedDomains...), c.Network.DeniedDomains...) {
		if err := validateDomainPattern(pattern); err != nil {
			return err
		}
	}
	if c.Network.GreyZoneAction == "proxy" && c.Network.UpstreamHTTPProxy == "" {
		return errors.New("network.upstream_http_proxy is required when grey_zone_action is proxy")
	}
	if c.Network.GreyZoneAction == "proxy" || c.Network.UpstreamHTTPProxy != "" {
		return errors.New("upstream proxy routing is not implemented by the current Ranch gate")
	}
	if len(c.Network.DeniedDomains) > 0 && !(len(c.Network.AllowedDomains) == 1 && c.Network.AllowedDomains[0] == "*") {
		return errors.New("denied domains require the Ranch network gate, which is not implemented")
	}
	if c.Commands.RuntimeExecPolicy == "argv" {
		return errors.New("argv-aware runtime command enforcement is not implemented")
	}
	if c.Devices.Mode != "auto" || len(c.Devices.Allow) > 0 {
		return errors.New("custom device exposure is not implemented")
	}

	if len(c.Network.AllowedDomains) > 1 || (len(c.Network.AllowedDomains) == 1 && c.Network.AllowedDomains[0] != "*") || c.Network.AllowLocalBinding || c.Network.AllowsLocalOutbound() || len(c.Network.LocalOutboundPorts) > 0 {
		return errors.New("requested network policy requires the Ranch gate or bridge, which is not implemented")
	}
	if c.Platform.AllowPty || len(c.Platform.MachLookup) > 0 || len(c.Platform.MachRegister) > 0 || c.Platform.WSLInterop != nil && *c.Platform.WSLInterop {
		return errors.New("requested platform or PTY policy is not implemented")
	}
	if len(c.Runtime.ExposePorts) > 0 {
		return errors.New("port exposure is not implemented")
	}
	if c.Network.UpstreamHTTPProxy != "" {
		parsed, err := url.Parse(c.Network.UpstreamHTTPProxy)
		if err != nil || parsed.Scheme != "http" || parsed.Host == "" {
			return errors.New("network.upstream_http_proxy must be an http URL")
		}
	}
	if c.Filesystem.StrictDenyRead && !c.Filesystem.DefaultDenyRead {
		return errors.New("filesystem.strict_deny_read requires filesystem.default_deny_read")
	}
	for _, port := range append(append([]int{}, c.Network.LocalOutboundPorts...), c.Runtime.ExposePorts...) {
		if port < 1 || port > 65535 {
			return fmt.Errorf("port %d is outside 1..65535", port)
		}
	}
	paths := append(append(append(append([]string{}, c.Filesystem.AllowWrite...), c.Filesystem.DenyWrite...), c.Filesystem.AllowRead...), c.Filesystem.DenyRead...)
	paths = append(paths, c.Filesystem.AllowExecute...)
	for _, path := range paths {
		if !filepath.IsAbs(path) {
			return fmt.Errorf("filesystem paths must be absolute: %q", path)
		}
	}
	for _, domain := range append(append([]string{}, c.Network.AllowedDomains...), c.Network.DeniedDomains...) {
		if err := validateDomainPattern(domain); err != nil {
			return err
		}
	}
	return nil
}

func validateDomainPattern(pattern string) error {
	if pattern == "*" {
		return nil
	}
	wildcard := strings.HasPrefix(pattern, "*.")
	host := pattern
	if wildcard {
		host = strings.TrimPrefix(pattern, "*.")
	} else if strings.Contains(pattern, "*") {
		return fmt.Errorf("wildcard must use leading *. form: %q", pattern)
	}
	if ip := net.ParseIP(host); ip != nil {
		if wildcard {
			return fmt.Errorf("wildcards cannot be applied to IP addresses: %q", pattern)
		}
		return nil
	}
	if len(host) > 253 || strings.HasSuffix(host, ".") {
		return fmt.Errorf("invalid domain pattern %q", pattern)
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return fmt.Errorf("invalid domain pattern %q", pattern)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-') {
				return fmt.Errorf("invalid domain pattern %q", pattern)
			}
		}
	}
	return nil
}

func (c CommandConfig) EffectiveDenies() []string {
	denies := append([]string(nil), c.Deny...)
	if c.UseDefaults != nil && *c.UseDefaults {
		denies = append(denies, defaultDeniedCommands...)
	}
	return denies
}

func (c NetworkConfig) AllowsLocalOutbound() bool {
	if c.AllowLocalOutbound != nil {
		return *c.AllowLocalOutbound
	}
	return c.AllowLocalBinding
}
