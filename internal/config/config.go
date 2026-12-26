// Package config loads the TOML configuration described in
// docs/specs/003-config-format.md.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/BurntSushi/toml"

	"github.com/c12o-dev/mask-pipe/internal/engine"
)

type Config struct {
	Builtin   map[string]bool  `toml:"builtin"`
	Custom    []CustomPattern  `toml:"custom"`
	Display   DisplayConfig    `toml:"display"`
	Allowlist []AllowlistEntry `toml:"allowlist"`

	Path     string   `toml:"-"` // file the config came from, if any
	Warnings []string `toml:"-"` // settings that have no effect
}

type CustomPattern struct {
	Name        string `toml:"name"`
	Pattern     string `toml:"pattern"`
	ShowTail    *int   `toml:"show_tail"`
	Replacement string `toml:"replacement"`
}

type DisplayConfig struct {
	MaskChar string `toml:"mask_char"`
	ShowTail int    `toml:"show_tail"`
	Color    bool   `toml:"color"`
}

type AllowlistEntry struct {
	Name    string `toml:"name"`
	Pattern string `toml:"pattern"`
}

func Default() *Config {
	return &Config{Display: DisplayConfig{Color: true}}
}

// Load finds and parses the config file. Without one it returns Default().
// builtins lists the valid keys of [builtin].
func Load(explicitPath string, builtins []string) (*Config, error) {
	path := findConfigFile(explicitPath)
	if path == "" {
		return Default(), nil
	}
	return loadFile(path, builtins)
}

func findConfigFile(explicit string) string {
	if explicit != "" {
		return explicit
	}
	if env := os.Getenv("MASK_PIPE_CONFIG"); env != "" {
		return env
	}
	if xdg := os.Getenv("XDG_CONFIG_HOME"); xdg != "" {
		p := filepath.Join(xdg, "mask-pipe", "config.toml")
		if fileExists(p) {
			return p
		}
	} else if home, err := os.UserHomeDir(); err == nil {
		p := filepath.Join(home, ".config", "mask-pipe", "config.toml")
		if fileExists(p) {
			return p
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		p := filepath.Join(home, ".mask-pipe.toml")
		if fileExists(p) {
			return p
		}
	}
	return ""
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func loadFile(path string, builtins []string) (*Config, error) {
	cfg := Default()
	cfg.Path = path
	meta, err := toml.DecodeFile(path, cfg)
	if err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	// A misspelt key would otherwise leave the user believing in a rule or a
	// setting that does nothing.
	var reported []string
	for _, key := range meta.Undecoded() {
		if slices.ContainsFunc(reported, func(p string) bool { return strings.HasPrefix(key.String(), p+".") }) {
			continue // the table around it is already reported
		}
		reported = append(reported, key.String())
		cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("config %s: unknown setting %q has no effect", path, key.String()))
	}
	for id := range cfg.Builtin {
		if !slices.Contains(builtins, id) {
			cfg.Warnings = append(cfg.Warnings, fmt.Sprintf("config %s: [builtin] has no pattern %q; see mask-pipe list-patterns", path, id))
		}
	}
	slices.Sort(cfg.Warnings)
	if err := validate(cfg); err != nil {
		return nil, fmt.Errorf("config %s: %w", path, err)
	}
	return cfg, nil
}

func validate(cfg *Config) error {
	if cfg.Display.MaskChar != "" {
		runes := []rune(cfg.Display.MaskChar)
		if len(runes) != 1 {
			return fmt.Errorf("[display].mask_char must be a single character, got %q", cfg.Display.MaskChar)
		}
	}

	if cfg.Display.ShowTail < 0 {
		return fmt.Errorf("[display].show_tail must not be negative")
	}

	names := make(map[string]bool)
	for i, c := range cfg.Custom {
		if c.Name == "" {
			return fmt.Errorf("[[custom]][%d]: name is required", i)
		}
		if c.Pattern == "" {
			return fmt.Errorf("[[custom]] %q: pattern is required", c.Name)
		}
		if _, err := regexp.Compile(c.Pattern); err != nil {
			return fmt.Errorf("[[custom]] %q: invalid regex: %w", c.Name, err)
		}
		if names[c.Name] {
			return fmt.Errorf("[[custom]] %q: duplicate name", c.Name)
		}
		names[c.Name] = true
	}

	for i, a := range cfg.Allowlist {
		if a.Name == "" {
			return fmt.Errorf("[[allowlist]][%d]: name is required", i)
		}
		if a.Pattern == "" {
			return fmt.Errorf("[[allowlist]] %q: pattern is required", a.Name)
		}
		if _, err := regexp.Compile(a.Pattern); err != nil {
			return fmt.Errorf("[[allowlist]] %q: invalid regex: %w", a.Name, err)
		}
	}
	return nil
}

// IsBuiltinEnabled checks if a built-in pattern is enabled. Default: true.
func (c *Config) IsBuiltinEnabled(id string) bool {
	if c.Builtin == nil {
		return true
	}
	enabled, exists := c.Builtin[id]
	if !exists {
		return true
	}
	return enabled
}

// AllowlistRegexps compiles the allowlist. An entry must match a whole value:
// if part of one were enough, a known example next to a real secret would
// release both.
func (c *Config) AllowlistRegexps() []*regexp.Regexp {
	var res []*regexp.Regexp
	for _, a := range c.Allowlist {
		re, _ := regexp.Compile("^(?:" + a.Pattern + ")$") // already validated
		res = append(res, re)
	}
	return res
}

// CustomRules compiles the [[custom]] entries.
func (c *Config) CustomRules() []engine.Custom {
	var res []engine.Custom
	for _, cp := range c.Custom {
		re, _ := regexp.Compile(cp.Pattern) // already validated
		res = append(res, engine.Custom{Name: cp.Name, Regex: re, Replacement: cp.Replacement, ShowTail: cp.ShowTail})
	}
	return res
}
