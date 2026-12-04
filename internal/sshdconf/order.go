// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import (
	"slices"
	"strconv"
	"strings"
)

// Order says how two values of a keyword compare: which one lets more
// logins in, or lets a login do more.
type Order int

const (
	// Unordered values cannot be compared: each one is a candidate.
	Unordered Order = iota
	// YesOpens: yes admits more than no.
	YesOpens
	// NoOpens: no admits more than yes; IgnoreRhosts' shosts-only
	// (reads .shosts, not .rhosts) is between them.
	NoOpens
	// RootLogin: yes > prohibit-password > forced-commands-only > no.
	RootLogin
	// Methods: a list without a required publickey admits more than
	// one with; "any" admits the most.
	Methods
	// AllowList: unset admits everyone; otherwise more entries admit
	// more, and several lists admit their union.
	AllowList
	// DenyList: unset denies nobody; fewer entries deny less, and
	// several lists deny at most what all of them name.
	DenyList
	// Paths: every path any value names is read: their union. sshd
	// skips an entry "none", so "none" alone reads no file.
	Paths
	// Every: one value each (a command, a file, an algorithm list);
	// every candidate is examined.
	Every
	// MoreOpens: a larger number admits more.
	MoreOpens
	// LessOpens: a smaller number admits more.
	LessOpens
	// Forwarding: yes, all > local, remote > no.
	Forwarding
	// PermitOpen: any > a list > none.
	PermitOpen
)

// orders is the order of every keyword that decides logins (by the
// name sshd -T prints), and of the access keywords check-setup reads.
var orders = map[string]Order{
	"passwordauthentication":          YesOpens,
	"kbdinteractiveauthentication":    YesOpens,
	"permitemptypasswords":            YesOpens,
	"pubkeyauthentication":            YesOpens,
	"hostbasedauthentication":         YesOpens,
	"hostbasedusesnamefrompacketonly": YesOpens,
	"gssapiauthentication":            YesOpens,
	"kerberosauthentication":          YesOpens,
	"ignorerhosts":                    NoOpens,
	"refuseconnection":                NoOpens,
	"disableforwarding":               NoOpens,
	"permitrootlogin":                 RootLogin,
	"authenticationmethods":           Methods,
	"allowusers":                      AllowList,
	"allowgroups":                     AllowList,
	"denyusers":                       DenyList,
	"denygroups":                      DenyList,
	"authorizedkeysfile":              Paths,
	"authorizedkeyscommand":           Every,
	"authorizedkeyscommanduser":       Every,
	"authorizedprincipalsfile":        Every,
	"authorizedprincipalscommand":     Every,
	"authorizedprincipalscommanduser": Every,
	"trustedusercakeys":               Every,
	"revokedkeys":                     Every,
	"pamservicename":                  Every,
	"pubkeyacceptedalgorithms":        Every,
	"hostbasedacceptedalgorithms":     Every,
	"casignaturealgorithms":           Every,
	"pubkeyauthoptions":               Every,
	"maxauthtries":                    MoreOpens,
	"requiredrsasize":                 LessOpens,
	"allowtcpforwarding":              Forwarding,
	"permitopen":                      PermitOpen,
}

// OrderOf is the order of key (as sshd -T prints it).
func OrderOf(key string) Order { return orders[key] }

// Ordered reports whether check-setup knows how key's values compare.
func Ordered(key string) bool { _, ok := orders[key]; return ok }

// Normalize writes val as sshd -T prints it: yes/no and other
// keywords in lower case, aliases resolved, lists blank-separated.
func Normalize(key, val string) string {
	val = strings.Join(strings.Fields(val), " ")
	switch orders[key] {
	case YesOpens, NoOpens, Forwarding:
		return strings.ToLower(val)
	case RootLogin:
		val = strings.ToLower(val)
		if val == "without-password" {
			return "prohibit-password"
		}
	case PermitOpen:
		if lv := strings.ToLower(val); lv == "any" || lv == "none" {
			return lv
		}
	case Methods:
		if strings.EqualFold(val, "any") {
			return "any"
		}
	case Paths:
		return strings.Join(paths(val), " ")
	}
	return val
}

// paths are the files an AuthorizedKeysFile value names, "none"
// standing for none at all.
func paths(val string) []string {
	var out []string
	for _, p := range strings.Fields(val) {
		if !strings.EqualFold(p, "none") {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return []string{"none"}
	}
	return out
}

// MethodsNeedKey reports whether every AuthenticationMethods list
// requires a public key.
func MethodsNeedKey(v string) bool {
	if v == "" || strings.EqualFold(v, "any") {
		return false
	}
	for _, list := range strings.Fields(v) {
		if !slices.Contains(strings.Split(list, ","), "publickey") {
			return false
		}
	}
	return true
}

func rank(o Order, v string) int {
	switch o {
	case NoOpens:
		return map[string]int{"yes": 0, "shosts-only": 1, "no": 2}[v]
	case RootLogin:
		return map[string]int{"yes": 3, "prohibit-password": 2, "forced-commands-only": 1, "no": 0}[v]
	case Forwarding:
		return map[string]int{"yes": 2, "all": 2, "local": 1, "remote": 1, "no": 0}[v]
	case PermitOpen:
		switch v {
		case "any":
			return 2
		case "none":
			return 0
		}
		return 1
	}
	return 0
}

// Loosens reports whether val, for key, can admit a login (or let a
// login do something) that than does not. When the two cannot be
// compared it says yes.
func Loosens(key, val, than string) bool {
	val, than = Normalize(key, val), Normalize(key, than)
	if val == than {
		return false
	}
	o, known := orders[key]
	switch {
	case !known:
		return true
	case o == YesOpens:
		return val == "yes"
	case o == NoOpens, o == RootLogin:
		return rank(o, val) > rank(o, than)
	case o == Forwarding:
		return rank(o, val) >= rank(o, than)
	case o == PermitOpen:
		switch {
		case than == "any", val == "none":
			return false
		case val == "any", than == "none":
			return true
		}
		return !subset(strings.Fields(val), strings.Fields(than))
	case o == Methods:
		return !(than == "any" || than == "" || (MethodsNeedKey(val) && !MethodsNeedKey(than)))
	case o == AllowList:
		if than == "" {
			return false
		}
		return val == "" || !subset(strings.Fields(val), strings.Fields(than))
	case o == DenyList:
		if val == "" {
			return than != ""
		}
		return !subset(strings.Fields(than), strings.Fields(val))
	case o == MoreOpens, o == LessOpens:
		a, err1 := strconv.Atoi(val)
		b, err2 := strconv.Atoi(than)
		if err1 != nil || err2 != nil {
			return true
		}
		return (o == MoreOpens && a > b) || (o == LessOpens && a < b)
	case o == Paths:
		if val == "none" {
			return false
		}
		return than == "none" || !subset(strings.Fields(val), strings.Fields(than))
	}
	return true // Every
}

func subset(a, b []string) bool {
	return !slices.ContainsFunc(a, func(x string) bool { return !slices.Contains(b, x) })
}

// Widest is the most permissive of vals for key, as one value: the
// highest in the order, the union of allow lists and of file paths,
// what every deny list names. It may combine values no connection
// gets. For an Every or Unordered key it is the first value; see
// Candidates.
func Widest(key string, vals []string) string {
	var vs []string
	for _, v := range vals {
		vs = append(vs, Normalize(key, v))
	}
	if len(vs) == 0 {
		return ""
	}
	o := orders[key]
	switch o {
	case YesOpens:
		if slices.Contains(vs, "yes") {
			return "yes"
		}
	case NoOpens, RootLogin, PermitOpen, Forwarding:
		if o == Forwarding && slices.Contains(vs, "local") && slices.Contains(vs, "remote") {
			return "yes"
		}
		if o == PermitOpen && !slices.Contains(vs, "any") {
			var u []string
			for _, v := range vs {
				if v != "none" {
					u = union(u, strings.Fields(v))
				}
			}
			if len(u) > 0 {
				return strings.Join(u, " ")
			}
			return "none"
		}
		best := vs[0]
		for _, v := range vs[1:] {
			if rank(o, v) > rank(o, best) {
				best = v
			}
		}
		return best
	case Methods:
		if slices.Contains(vs, "any") || slices.Contains(vs, "") {
			return "any"
		}
		for _, v := range vs {
			if !MethodsNeedKey(v) {
				return v
			}
		}
	case AllowList:
		if slices.Contains(vs, "") {
			return ""
		}
		var u []string
		for _, v := range vs {
			u = union(u, strings.Fields(v))
		}
		return strings.Join(u, " ")
	case DenyList:
		common := strings.Fields(vs[0])
		for _, v := range vs[1:] {
			f := strings.Fields(v)
			common = slices.DeleteFunc(common, func(x string) bool { return !slices.Contains(f, x) })
		}
		return strings.Join(common, " ")
	case Paths:
		var u []string
		for _, v := range vs {
			if v != "none" {
				u = union(u, strings.Fields(v))
			}
		}
		if len(u) == 0 {
			return "none"
		}
		return strings.Join(u, " ")
	case MoreOpens, LessOpens:
		best, bn := vs[0], 0
		for i, v := range vs {
			n, err := strconv.Atoi(v)
			if err != nil {
				continue
			}
			if i == 0 || best == "" || (o == MoreOpens && n > bn) || (o == LessOpens && n < bn) {
				best, bn = v, n
			}
		}
		return best
	}
	return vs[0]
}

// Candidates are the distinct values of vals for key, in order: what
// each must be examined for when the values cannot be merged.
func Candidates(key string, vals []string) []string {
	var out []string
	for _, v := range vals {
		if v = Normalize(key, v); !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}

func union(a, b []string) []string {
	for _, x := range b {
		if !slices.Contains(a, x) {
			a = append(a, x)
		}
	}
	return a
}
