// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package sshdconf reads, writes and verifies sshd's configuration.
// It is the only code that writes sshd's files.
package sshdconf

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
)

// Sys is everything the package does to the machine; tests replace
// it. Root is prefixed to every path ("" on a real host).
type Sys struct {
	Root string
	Run  func(ctx context.Context, name string, arg ...string) (stdout []byte, err error)
	// OnCreate, when set, is told the host path of every directory
	// the package had to create for sshd to run.
	OnCreate func(dir string)
	// Config and Args are the running sshd's -f file ("" for
	// sshd_config) and the options it was started with that change its
	// settings: every sshd -t and -T is run with them (WithCmdline).
	Config string
	Args   []string
}

// Host returns the Sys for the machine the process runs on. It is
// the only way to get real commands: a nil Run fails.
func Host() Sys { return Sys{Run: execRun} }

func execRun(ctx context.Context, name string, arg ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, arg...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			return stdout.Bytes(), err
		}
		return stdout.Bytes(), fmt.Errorf("%w: %s", err, msg)
	}
	return stdout.Bytes(), nil
}

func (s Sys) run(ctx context.Context, name string, arg ...string) ([]byte, error) {
	if s.Run == nil {
		return nil, errors.New("sshdconf: no command runner configured")
	}
	return s.Run(ctx, name, arg...)
}

func (s Sys) path(p string) string { return s.Root + p }

const (
	// DropInDir is the directory sshd_config includes.
	DropInDir = "/etc/ssh/sshd_config.d"
	// DropInName sorts before the other files: the first
	// occurrence of a keyword wins.
	DropInName = "00-labgrid-bouncer.conf"

	sshdConfig = "/etc/ssh/sshd_config"
	includeArg = DropInDir + "/*.conf"
)

var (
	ErrExists      = errors.New("sshdconf: the drop-in already exists")
	ErrModified    = errors.New("sshdconf: the drop-in was changed by hand")
	ErrNotIncluded = errors.New("sshdconf: sshd_config does not include the drop-in directory")
)

// Block is the configuration the bouncer puts into sshd.
type Block struct {
	Binary string // absolute path of labgrid-bouncer
	User   string // command user
	Config string // "" for the default config path
}

func (b Block) command(kind string) string {
	c := b.Binary + " check"
	if b.Config != "" {
		c += " --config " + b.Config
	}
	return c + " " + kind + " %u %t %k %U"
}

// Lines returns the file's content. The principals command comes
// first: on OpenSSH 9.0 to 9.3 a keys command before it makes sshd
// drop the principals command silently.
func (b Block) Lines() []string {
	return []string{
		`# Written by "labgrid-bouncer setup"; undo with "labgrid-bouncer remove".`,
		"AuthorizedPrincipalsCommand " + b.command("principals"),
		"AuthorizedPrincipalsCommandUser " + b.User,
		"AuthorizedKeysCommand " + b.command("keys"),
		"AuthorizedKeysCommandUser " + b.User,
		"AuthorizedPrincipalsFile none",
	}
}

func (b Block) content() []byte {
	return []byte(strings.Join(b.Lines(), "\n") + "\n")
}

func (s Sys) dropIn() string { return s.path(filepath.Join(DropInDir, DropInName)) }

// Install writes DropInDir/DropInName (mode 0644) and returns its
// path. It refuses when the file exists or when sshd_config does not
// include the directory. The file is written under a temporary name
// in the same directory, synced and linked into place.
func Install(s Sys, b Block) (path string, err error) {
	path = s.dropIn()
	if _, err := os.Lstat(path); err == nil {
		return "", ErrExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	ok, err := Included(s)
	if err != nil {
		return "", err
	}
	if !ok {
		return "", ErrNotIncluded
	}
	if err := writeAtomic(path, b.content()); err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", ErrExists
		}
		return "", err
	}
	return path, nil
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".labgrid-bouncer-*.tmp")
	if err != nil {
		return err
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(0o644); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	// Link, not rename: a file created since the caller's check
	// must not be replaced.
	err = os.Link(name, path)
	os.Remove(name)
	if err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		d.Sync()
		d.Close()
	}
	return nil
}

// Uninstall deletes the file. It never writes "none" to undo a
// keyword. When the file's content differs from b.Lines() it changes
// nothing and returns ErrModified; a file already gone is not an
// error.
func Uninstall(s Sys, b Block) error {
	data, err := os.ReadFile(s.dropIn())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(data, b.content()) {
		return ErrModified
	}
	if err := os.Remove(s.dropIn()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Ours reports whether data sets what b sets: comments and blank
// lines aside, exactly b's settings in b's order, at global level,
// with both commands in b's form or both without the trailing %U.
// It is for a drop-in deployed without setup, whose comment lines
// may differ from setup's.
func (b Block) Ours(data []byte) bool {
	var got [][]string
	for _, line := range strings.Split(string(data), "\n") {
		kw, args, err := SplitLine(line)
		if err != nil {
			return false
		}
		if kw != "" {
			got = append(got, append([]string{kw}, args...))
		}
	}
	same := func(four bool) bool {
		want := b.expected()
		if len(got) != len(want) {
			return false
		}
		for i, w := range want {
			v := w[1]
			if four && strings.HasSuffix(w[0], "command") {
				v = strings.TrimSuffix(v, " %U")
			}
			if !slices.Equal(got[i], append([]string{w[0]}, strings.Fields(v)...)) {
				return false
			}
		}
		return true
	}
	return same(false) || same(true)
}

// UninstallOurs deletes the drop-in when b.Ours accepts it and
// returns what it held, for Reinstate; otherwise it changes nothing
// and returns ErrModified. A file already gone is not an error.
func UninstallOurs(s Sys, b Block) ([]byte, error) {
	data, err := os.ReadFile(s.dropIn())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !b.Ours(data) {
		return nil, ErrModified
	}
	if err := os.Remove(s.dropIn()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return data, nil
}

// Reinstate puts back a drop-in UninstallOurs removed. It refuses an
// existing file as Install does.
func Reinstate(s Sys, data []byte) error {
	if err := writeAtomic(s.dropIn(), data); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrExists
		}
		return err
	}
	return nil
}

// PresentOurs is Present with b.Ours in place of the exact content.
func PresentOurs(s Sys, b Block) (exists, ours bool) {
	data, err := os.ReadFile(s.dropIn())
	if err != nil {
		return false, false
	}
	return true, b.Ours(data)
}

// Present reports whether the drop-in exists and whether its content
// equals b.Lines().
func Present(s Sys, b Block) (exists, same bool) {
	data, err := os.ReadFile(s.dropIn())
	if err != nil {
		return false, false
	}
	return true, bytes.Equal(data, b.content())
}
