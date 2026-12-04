// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package install

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

const (
	// ServiceUser is the command user setup writes; the group has the
	// same name. A drop-in deployed by hand may name another user:
	// check-setup takes sshd's own view of it.
	ServiceUser = "labgrid-bouncer"
	RecordPath  = StateDir + "/setup.json"
	ConfigDir   = "/etc/labgrid-bouncer"
	UnitPath    = "/etc/systemd/system/labgrid-bouncer.service"
	// UnitOverrideDir holds drop-ins that change the unit; setup and
	// remove never write or delete it.
	UnitOverrideDir = UnitPath + ".d"
)

// Record is what remove needs. setup writes it before its first
// change with Status "pending", holding Block, Previous and
// SSHDUnit, and saves it again before each step with that step's
// flags set: a flag means "may have been done". A save that fails
// fails the step. Every undo is idempotent for that reason.
type Record struct {
	Version          string
	Status           string // "pending", "complete", or "removing"
	SetupStatus      string // with "removing": the status setup left
	Binary           string
	CreatedUser      bool
	CreatedGroup     bool
	CreatedStateDir  bool
	CreatedConfigDir bool
	WroteConfig      bool
	ConfigPath       string
	WroteUnit        bool
	DropIn           bool   // the sshd drop-in may be in place
	SSHDUnit         string // sshdconf.ActiveUnit before setup
	Block            sshdconf.Block
	Previous         sshdconf.Previous
	GroupGID         string // a group setup did not create, kept by remove
	// DropInText is the drop-in as written, so that a later version
	// whose Block writes other lines still knows it as setup's.
	DropInText string `json:",omitempty"`
}

// RemovedPath is what a remove without --purge kept, for a later
// remove --purge: the record with Status "removed".
const RemovedPath = StateDir + "/removed.json"

// LoadRecord reads the record; a missing file is found == false
// without an error.
func LoadRecord(s sshdconf.Sys) (rec Record, found bool, err error) {
	return loadAt(s, RecordPath)
}

// LoadRemoved reads RemovedPath as LoadRecord reads the record.
func LoadRemoved(s sshdconf.Sys) (rec Record, found bool, err error) {
	return loadAt(s, RemovedPath)
}

// SaveRemoved writes r to RemovedPath as Save writes the record.
func SaveRemoved(s sshdconf.Sys, r Record) error { return r.saveAt(s, RemovedPath) }

// DeleteRemoved removes RemovedPath; a missing one is not an error.
func DeleteRemoved(s sshdconf.Sys) error {
	if err := StateDirSafe(s); err != nil {
		return err
	}
	if err := os.Remove(s.Root + RemovedPath); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func loadAt(s sshdconf.Sys, at string) (rec Record, found bool, err error) {
	if err := StateDirSafe(s); err != nil {
		return Record{}, false, err
	}
	data, err := readNoFollow(s.Root + at)
	if errors.Is(err, fs.ErrNotExist) {
		return Record{}, false, nil
	}
	if err != nil {
		return Record{}, false, err
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return Record{}, false, fmt.Errorf("%s: %w", at, err)
	}
	return rec, true, nil
}

// Save writes the record (mode 0600) by temporary file and rename,
// creating its directory (0700) if needed.
func (r Record) Save(s sshdconf.Sys) error { return r.saveAt(s, RecordPath) }

func (r Record) saveAt(s sshdconf.Sys, at string) error {
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	path := s.Root + at
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := StateDirSafe(s); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".setup-*.json")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after a successful rename
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(append(data, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// DeleteRecord removes the record; a missing one is not an error.
func DeleteRecord(s sshdconf.Sys) error {
	if err := StateDirSafe(s); err != nil {
		return err
	}
	err := os.Remove(s.Root + RecordPath)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
