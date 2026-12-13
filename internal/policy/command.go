package policy

import (
	"fmt"
	"strings"
)

func CheckCommand(argv []string, config CommandConfig) error {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return fmt.Errorf("command is empty")
	}
	for _, rule := range config.Allow {
		if matchesArgvPrefix(argv, strings.Fields(rule)) {
			return nil
		}
	}
	for _, rule := range config.EffectiveDenies() {
		if matchesArgvPrefix(argv, strings.Fields(rule)) {
			return fmt.Errorf("command %q is denied by configured policy", strings.Join(argv, " "))
		}
	}
	return nil
}

func matchesArgvPrefix(argv, rule []string) bool {
	if len(rule) == 0 || len(rule) > len(argv) {
		return false
	}
	for index, token := range rule {
		if token != argv[index] {
			return false
		}
	}
	return true
}
