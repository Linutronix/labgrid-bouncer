// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package config loads the single TOML file shared by the daemon and
// the check command.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// DefaultPath is where the daemon and check command look for the file.
const DefaultPath = "/etc/labgrid-bouncer/config.toml"

// Duration is a time.Duration that decodes from a string like "15s".
type Duration struct{ time.Duration }

// UnmarshalText parses a non-negative time.ParseDuration string.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	if v < 0 {
		return fmt.Errorf("negative duration %q", b)
	}
	d.Duration = v
	return nil
}

// Config is the decoded configuration with defaults applied.
type Config struct {
	Coordinator       string   `toml:"coordinator"`
	Exporters         []string `toml:"exporters"`
	Users             string   `toml:"users"`
	BypassPrincipals  []string `toml:"bypass_principals"`
	BypassKeys        []string `toml:"bypass_keys"` // fingerprints
	RequirePrincipals []string `toml:"require_principals"`
	Accounts          []string `toml:"accounts"`        // logins any holder may use
	ExemptAccounts    []string `toml:"exempt_accounts"` // privileged logins exempt keys may use
	HonourAllowed     bool     `toml:"honour_allowed"`
	ReleaseGrace      Duration `toml:"release_grace"`
	CoordinatorGrace  Duration `toml:"coordinator_grace"`
	StateDir          string   `toml:"state_dir"`
	Socket            string   `toml:"socket"`
	SocketGroup       string   `toml:"socket_group"` // group that may open Socket
	Host              string   `toml:"host"`

	Mode                   string `toml:"mode"` // "observe", "enforce"
	PreviousPrincipalsFile string `toml:"previous_principals_file"`
	// EndSessionScope also ends what an ended login left in its
	// logind session scope.
	EndSessionScope bool `toml:"end_session_scope"`
	// MetricsFile, when set, is where the daemon writes its metrics
	// for node_exporter's textfile collector.
	MetricsFile string `toml:"metrics_file"`
}

// Observe reports whether the check only reports what the previous
// rule gives.
func (c Config) Observe() bool { return c.Mode == "observe" }

// ValidPreviousFile reports whether pattern is usable as the previous
// principals file: an absolute path whose only tokens are %u, %U and
// %%.
func ValidPreviousFile(pattern string) bool {
	if !strings.HasPrefix(pattern, "/") || strings.ContainsAny(pattern, "\x00\n") {
		return false
	}
	for _, seg := range strings.Split(pattern, "/") {
		if seg == ".." {
			return false
		}
	}
	for i := 0; i < len(pattern); i++ {
		if pattern[i] != '%' {
			continue
		}
		if i+1 >= len(pattern) || !strings.ContainsRune("uU%", rune(pattern[i+1])) {
			return false
		}
		i++
	}
	return true
}

// Load reads and validates the file at path. Every error is prefixed
// with the path. Unknown keys are an error.
func Load(path string) (Config, error) {
	c, unknown, bad, err := load(path)
	if err != nil {
		return Config{}, err
	}
	if len(bad) > 0 {
		return Config{}, fmt.Errorf("%s: %s", path, bad[0].msg)
	}
	if len(unknown) > 0 {
		return Config{}, fmt.Errorf("%s: unknown keys: %s", path, strings.Join(unknown, ", "))
	}
	return c, nil
}

// LoadLenient is Load for the check: unknown keys are returned instead
// of failing, so a slip in the file does not also lock out the exempt
// principals and keys. Every other error is still an error.
func LoadLenient(path string) (Config, []string, error) {
	c, unknown, bad, err := load(path)
	if err != nil {
		return Config{}, nil, err
	}
	for _, b := range bad {
		if b.key == "coordinator" {
			continue // kept as written; only the daemon dials it
		}
		unknown = append(unknown, b.key)
		if b.key == "mode" {
			c.Mode = "enforce"
		}
	}
	return c, unknown, nil
}

// badSetting is a setting whose value the strict loader rejects.
type badSetting struct{ key, msg string }

func load(path string) (Config, []string, []badSetting, error) {
	c := Config{
		Mode:             "enforce",
		HonourAllowed:    true,
		EndSessionScope:  true,
		CoordinatorGrace: Duration{15 * time.Second},
		StateDir:         "/var/lib/labgrid-bouncer",
		Socket:           "/run/labgrid-bouncer/check.sock",
	}
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		if os.IsNotExist(err) || !strings.Contains(err.Error(), path) {
			return Config{}, nil, nil, fmt.Errorf("%s: %w", path, err)
		}
		return Config{}, nil, nil, err
	}
	var unknown []string
	for _, k := range md.Undecoded() {
		unknown = append(unknown, k.String())
	}
	if strings.TrimSpace(c.Coordinator) == "" {
		return Config{}, nil, nil, fmt.Errorf("%s: coordinator is required", path)
	}
	if md.IsDefined("host") && strings.TrimSpace(c.Host) == "" {
		return Config{}, nil, nil, fmt.Errorf("%s: host must not be empty", path)
	}
	lists := []struct {
		key string
		v   []string
	}{
		{"exporters", c.Exporters},
		{"bypass_principals", c.BypassPrincipals},
		{"bypass_keys", c.BypassKeys},
		{"require_principals", c.RequirePrincipals},
		{"accounts", c.Accounts},
		{"exempt_accounts", c.ExemptAccounts},
	}
	for _, l := range lists {
		for _, s := range l.v {
			if strings.TrimSpace(s) == "" {
				return Config{}, nil, nil, fmt.Errorf("%s: %s contains an empty string", path, l.key)
			}
		}
	}
	var bad []badSetting
	if n, err := NormalizeCoordinator(c.Coordinator); err != nil {
		bad = append(bad, badSetting{"coordinator", fmt.Sprintf("coordinator %q: %v", c.Coordinator, err)})
	} else {
		c.Coordinator = n
	}
	if c.Mode != "observe" && c.Mode != "enforce" {
		bad = append(bad, badSetting{"mode", fmt.Sprintf("mode must be \"observe\" or \"enforce\", got %q", c.Mode)})
	}
	if c.PreviousPrincipalsFile != "" && !ValidPreviousFile(c.PreviousPrincipalsFile) {
		bad = append(bad, badSetting{"previous_principals_file", fmt.Sprintf(
			"previous_principals_file must be an absolute path whose only tokens are %%u, %%U and %%%%, got %q", c.PreviousPrincipalsFile)})
	}
	if c.MetricsFile != "" && !validMetricsFile(c.MetricsFile) {
		bad = append(bad, badSetting{"metrics_file", fmt.Sprintf(
			"metrics_file must be a clean absolute path of a file, got %q", c.MetricsFile)})
	}
	return c, unknown, bad, nil
}

func validMetricsFile(p string) bool {
	return filepath.IsAbs(p) && filepath.Clean(p) == p && p != "/" &&
		!strings.ContainsAny(p, "\x00\n")
}

var (
	modeLine = regexp.MustCompile(`^[ \t]*mode[ \t]*=[ \t]*"([^"]*)"[ \t]*(#.*)?$`)
	modeKey  = regexp.MustCompile(`^[ \t]*("mode"|'mode'|mode)[ \t]*=`)
	prevLine = regexp.MustCompile(`^[ \t]*previous_principals_file[ \t]*=[ \t]*"([^"\\]*)"[ \t]*(#.*)?$`)
)

const prevKey = "previous_principals_file"

// knownKey reports whether key is a setting of Config.
func knownKey(key string) bool {
	t := reflect.TypeOf(Config{})
	for i := 0; i < t.NumField(); i++ {
		if t.Field(i).Tag.Get("toml") == key {
			return true
		}
	}
	return false
}

// MaybePreviousKey reports whether key, which the loader did not
// recognise, may be meant as previous_principals_file: then the
// previous rule is not known for certain.
func MaybePreviousKey(key string) bool {
	k := strings.ToLower(key)
	switch k {
	case prevKey, "bypass_principals", "require_principals":
		return k != key
	}
	return strings.Contains(k, "previous") || strings.Contains(k, "principals")
}

// Peek reads only mode and previous_principals_file, ignoring every
// other key and every error in them. When the file is not valid TOML
// it scans the lines before the first table header instead, skipping
// comments and multi-line strings. mode is always "observe" or
// "enforce"; anything else, a missing key, conflicting repeats or a
// mode line the scan cannot read give "enforce". previousErr is set
// when previous_principals_file may be set but its value cannot be
// read for certain; previousFile is then "". The scan decodes no
// escape: a quoted key may spell the setting in escapes, so any line
// other than the bare key with a plain double-quoted value that may
// name it gives previousErr. Without a valid previous file, any key
// that is not a setting (or any line the scan cannot read as one) also
// gives previousErr: it may be the previous file's name misspelt.
func Peek(path string) (mode, previousFile string, previousErr error) {
	mode, previousFile, unknown, previousErr := peek(path)
	if previousErr == nil && unknown != "" && !ValidPreviousFile(previousFile) {
		previousErr = fmt.Errorf("unrecognised setting %q and no valid %s", unknown, prevKey)
	}
	if previousErr != nil {
		previousFile = ""
	}
	return mode, previousFile, previousErr
}

// peek is Peek before the unknown-key rule; unknown is the first key
// that is not a setting, "" when none.
func peek(path string) (mode, previousFile, unknown string, previousErr error) {
	var m map[string]any
	if md, err := toml.DecodeFile(path, &m); err == nil {
		mode, _ = m["mode"].(string)
		for _, k := range md.Keys() {
			if MaybePreviousKey(k.String()) {
				return normaliseMode(mode), "", "", fmt.Errorf("unrecognised key %q", k.String())
			}
			if unknown == "" && !knownKey(k.String()) {
				unknown = k.String()
			}
		}
		if v, ok := m[prevKey]; ok {
			s, ok := v.(string)
			if !ok {
				return normaliseMode(mode), "", "", fmt.Errorf("%s is not a string", prevKey)
			}
			previousFile = s
		}
		return normaliseMode(mode), previousFile, unknown, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "enforce", "", "", nil
	}
	var modes, prevs []string
	unreadableMode := false
	ml, inTable := "", false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSuffix(line, "\r")
		open := ml
		ml = scanLine(line, ml)
		if open != "" {
			if strings.Contains(strings.ToLower(line), prevKey) {
				previousErr = fmt.Errorf("%s inside a multi-line string", prevKey)
			}
			continue
		}
		trimmed := strings.TrimLeft(line, " \t")
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			inTable = true
			if unknown == "" {
				unknown = strings.TrimSpace(line)
			}
		}
		if key, _, ok := strings.Cut(line, "="); ok && unknown == "" && !inTable &&
			!knownKey(strings.TrimSpace(key)) {
			unknown = strings.TrimSpace(key)
		}
		if !inTable {
			if g := modeLine.FindStringSubmatch(line); g != nil {
				modes = append(modes, g[1])
			} else if modeKey.MatchString(line) {
				unreadableMode = true
			}
		}
		g := prevLine.FindStringSubmatch(line)
		if g != nil && !inTable {
			prevs = append(prevs, g[1])
			continue
		}
		if key, _, ok := strings.Cut(line, "="); ok && MaybePreviousKey(strings.Trim(key, " \t\"'")) ||
			strings.Contains(strings.ToLower(line), prevKey) {
			previousErr = fmt.Errorf("line %q cannot be read", line)
		}
	}
	switch {
	case previousErr != nil:
	case len(prevs) > 1:
		previousErr = fmt.Errorf("%s set more than once", prevKey)
	case len(prevs) == 1:
		previousFile = prevs[0]
	case strings.Contains(strings.ToLower(string(b)), prevKey):
		previousErr = fmt.Errorf("%s mentioned but no value read", prevKey)
	}
	if previousErr != nil {
		previousFile = ""
	}
	if unreadableMode {
		return "enforce", previousFile, unknown, previousErr
	}
	for _, v := range modes {
		if v != modes[0] {
			return "enforce", previousFile, unknown, previousErr
		}
	}
	if len(modes) > 0 {
		mode = modes[0]
	}
	return normaliseMode(mode), previousFile, unknown, previousErr
}

func normaliseMode(m string) string {
	if m == "observe" {
		return m
	}
	return "enforce"
}

// scanLine returns the multi-line string delimiter still open at the
// end of line (three double or three single quotes, or ""), given the
// one open at its start.
func scanLine(line, open string) string {
	for i := 0; i < len(line); {
		if open != "" {
			if open == `"""` && line[i] == '\\' {
				i += 2
			} else if strings.HasPrefix(line[i:], open) {
				open = ""
				i += 3
			} else {
				i++
			}
			continue
		}
		switch c := line[i]; c {
		case '#':
			return ""
		case '"', '\'':
			if d := strings.Repeat(string(c), 3); strings.HasPrefix(line[i:], d) {
				open = d
				i += 3
				continue
			}
			for i++; i < len(line) && line[i] != c; i++ {
				if c == '"' && line[i] == '\\' {
					i++
				}
			}
			i++
		default:
			i++
		}
	}
	return open
}
