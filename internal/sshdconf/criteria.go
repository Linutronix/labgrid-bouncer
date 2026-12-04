// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import "strings"

// Criterion is one criterion of a Match line: Key in lower case, Name
// as written, Arg its argument ("" for all and invalid-user).
type Criterion struct{ Key, Name, Arg string }

// criterionKeys are the criteria sshd knows; sshd 10 also reads those
// with an argument written NAME=VALUE.
var criterionKeys = []string{"user", "group", "host", "address", "localaddress", "localport", "rdomain", "version"}

// ParseCriteria splits a Match line's arguments into criteria as sshd
// reads them: all and invalid-user take no argument, every other
// criterion the next argument or, for a known one, what follows "=".
// What sshd rejects (an unknown criterion) is kept as written.
func ParseCriteria(f []string) []Criterion {
	var out []Criterion
	for i := 0; i < len(f); i++ {
		if k, arg, ok := strings.Cut(f[i], "="); ok && containsFold(criterionKeys, k) {
			out = append(out, Criterion{Key: strings.ToLower(k), Name: k, Arg: arg})
			continue
		}
		k := strings.ToLower(f[i])
		c := Criterion{Key: k, Name: f[i]}
		if k != "all" && k != "invalid-user" && i+1 < len(f) {
			i++
			c.Arg = f[i]
		}
		out = append(out, c)
	}
	return out
}

func containsFold(list []string, s string) bool {
	for _, x := range list {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}
