// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"sync"
)

// Users maps key fingerprints to user names, from a file of lines
// "name <key type> <base64> [comment]".
type Users struct {
	path string
	mu   sync.RWMutex
	by   map[string]string
}

// LoadUsers reads path; the empty path gives an empty set.
func LoadUsers(path string) (*Users, error) {
	u := &Users{path: path, by: map[string]string{}}
	if path == "" {
		return u, nil
	}
	if err := u.Reload(); err != nil {
		return nil, err
	}
	return u, nil
}

// Name returns the user listed for a key fingerprint.
func (u *Users) Name(fingerprint string) (string, bool) {
	u.mu.RLock()
	defer u.mu.RUnlock()
	n, ok := u.by[fingerprint]
	return n, ok
}

// Reload re-reads the file; on error the previous content stays.
func (u *Users) Reload() error {
	if u.path == "" {
		return nil
	}
	by, err := readUsers(u.path)
	if err != nil {
		return err
	}
	u.mu.Lock()
	u.by = by
	u.mu.Unlock()
	return nil
}

func readUsers(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	by := map[string]string{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			return nil, fmt.Errorf("%s: line %d: want name, key type, key", path, n)
		}
		p, err := Parse(fields[1], fields[2])
		if err != nil {
			return nil, fmt.Errorf("%s: line %d: %w", path, n, err)
		}
		if p.IsCert {
			return nil, fmt.Errorf("%s: line %d: certificate where a plain key is expected", path, n)
		}
		if prev, dup := by[p.Fingerprint]; dup {
			return nil, fmt.Errorf("%s: line %d: key already listed for %q (%s)",
				path, n, prev, p.Fingerprint)
		}
		by[p.Fingerprint] = fields[0]
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return by, nil
}
