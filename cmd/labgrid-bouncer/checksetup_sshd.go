// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Linutronix/labgrid-bouncer/internal/install"
	"github.com/Linutronix/labgrid-bouncer/internal/sshdconf"
)

// matchSetting is one keyword line of a Match block: keyword as
// sshd_config(5) spells it, key as sshd -T prints it, and the file
// and line it is read from (an Include's, inside the block).
type matchSetting struct {
	keyword, key, value string
	file                string
	line                int
	seq                 int // position in sshd's reading order
	class               sshdconf.Class
}

func (s matchSetting) String() string {
	return strings.TrimSpace(s.keyword + " " + s.value)
}

type matchBlock struct {
	*sshdconf.Match
	sets []matchSetting
}

func (b *matchBlock) where() string { return b.Where() }

// crit is every criterion sshd requires for the block to apply.
func (b *matchBlock) crit() []criterion {
	var out []criterion
	for p := b.Match; p != nil; p = p.Parent {
		out = append(sshdconf.ParseCriteria(p.Criteria), out...)
	}
	return out
}

// login are the block's settings that decide who logs in or how;
// access those that decide what a login may do.
func (b *matchBlock) of(c sshdconf.Class) []matchSetting {
	var out []matchSetting
	for _, s := range b.sets {
		if s.class == c {
			out = append(out, s)
		}
	}
	return out
}

// connDependent reports whether sshd applies the block to some
// connections of an account and not to others.
func (b *matchBlock) connDependent() bool {
	conn, unknown := connectionCriteria(b.crit())
	return len(conn)+len(unknown) > 0
}

// matchBlocks returns the Match blocks of sshd's files with what they
// set, and the files read. What cannot be read or understood is kept
// in v.textProblems.
func (v *verifier) matchBlocks() ([]*matchBlock, []string) {
	f, err := sshdconf.ReadFiles(v.e.Sys)
	if err != nil {
		v.textProblems = append(v.textProblems, sshdconf.ReadProblem{Where: v.e.Sys.ConfigPath(),
			What: "cannot be read (" + v.p.unroot(err.Error()) + ")"})
		return nil, nil
	}
	v.textProblems = append(v.textProblems, f.Problems...)
	v.sshdDirs = f.Dirs
	var blocks []*matchBlock
	of := map[*sshdconf.Match]*matchBlock{}
	for _, m := range f.Blocks {
		of[m] = &matchBlock{Match: m}
		blocks = append(blocks, of[m])
	}
	for _, s := range f.Settings {
		if s.Match == nil {
			continue
		}
		b := of[s.Match]
		b.sets = append(b.sets, matchSetting{keyword: sshdconf.KeywordName(s.Keyword), key: sshdconf.DumpKey(s.Keyword),
			value: strings.Join(s.Args, " "), file: s.File, line: s.Line, seq: s.Seq, class: sshdconf.KeywordClass(s.Keyword)})
	}
	return blocks, f.Read
}

type criterion = sshdconf.Criterion

// wildMatch is sshd's pattern match: "*" and "?" only.
func wildMatch(s, pat string) bool {
	if pat == "" {
		return s == ""
	}
	switch pat[0] {
	case '*':
		for i := 0; i <= len(s); i++ {
			if wildMatch(s[i:], pat[1:]) {
				return true
			}
		}
		return false
	case '?':
		return s != "" && wildMatch(s[1:], pat[1:])
	}
	return s != "" && s[0] == pat[0] && wildMatch(s[1:], pat[1:])
}

// matchList is sshd's pattern list: a negated match vetoes.
func matchList(s, list string) bool {
	got := false
	for _, p := range strings.Split(list, ",") {
		if neg := strings.HasPrefix(p, "!"); neg {
			if wildMatch(s, p[1:]) {
				return false
			}
		} else if wildMatch(s, p) {
			got = true
		}
	}
	return got
}

// neverMatches reports criteria sshd never matches: a pattern list of
// negations only matches nothing (match_pattern_list, addr_match_list).
func neverMatches(crit []criterion) bool {
	return slices.ContainsFunc(crit, func(c criterion) bool {
		switch c.Key {
		case "user", "group", "host", "address", "localaddress":
		default:
			return false
		}
		return !slices.ContainsFunc(strings.Split(c.Arg, ","), func(p string) bool { return !strings.HasPrefix(p, "!") })
	})
}

// mayMatch reports whether the criteria can match a's logins: User
// and Group are decided, everything else may match.
func (v *verifier) mayMatch(crit []criterion, a account, gs []groupEntry) bool {
	if neverMatches(crit) {
		return false
	}
	for _, c := range crit {
		switch c.Key {
		case "user":
			if !matchList(a.name, c.Arg) {
				return false
			}
		case "group":
			hit := false
			for _, g := range gs {
				if (g.gid == a.gid || slices.Contains(g.members, a.name)) && matchList(g.name, c.Arg) {
					hit = true
				}
			}
			// Groups from a directory service may hold the account.
			if !hit && v.groupsFromFiles() && !a.directory {
				return false
			}
		}
	}
	return true
}

// connectionCriteria lists the criteria that depend on the connection,
// which sshd -T can be asked about only for one connection at a time,
// and the ones check-setup does not know.
func connectionCriteria(crit []criterion) (conn, unknown []string) {
	for _, c := range crit {
		switch c.Key {
		case "all", "user", "group", "invalid-user", "version":
			// Version is the binary's own: sshd -T applies it in every view.
		case "host", "address", "localaddress", "localport", "rdomain":
			conn = append(conn, c.Name)
		default:
			unknown = append(unknown, c.Name)
		}
	}
	return conn, unknown
}

// invalidUser reports a block for accounts sshd cannot find, which
// no local account is.
func invalidUser(crit []criterion) bool {
	return slices.ContainsFunc(crit, func(c criterion) bool { return c.Key == "invalid-user" })
}

// methodsNeedKey reports whether every AuthenticationMethods list
// requires a public key.
func methodsNeedKey(v string) bool { return sshdconf.MethodsNeedKey(v) }

// loosens reports whether key k (as sshd -T prints it) set to val
// can admit a login the global view refuses, by the keyword's order
// (sshdconf.Loosens): an Allow or Deny list in a block replaces the
// global one, and may admit more as well as less.
func (v *verifier) loosens(k, val string) bool {
	return sshdconf.Loosens(k, val, v.global[k])
}

// The connections every account's view is taken for, and the view
// with no connection criterion matched; setup's verification uses the
// first two.
const (
	viewLocal  = 0
	viewRemote = 1
	viewBase   = 2
)

var (
	viewConns = sshdconf.ViewConns
	viewNames = [3]string{sshdconf.ViewNames[0], sshdconf.ViewNames[1],
		"for connections no Match block on the connection matches"}
)

// sshdPort is the first port sshd listens on.
func (v *verifier) sshdPort() int { return sshdconf.Port(v.global) }

// viewBudget bounds the time spent asking sshd about accounts: a host
// with a large directory service may list thousands.
const viewBudget = 2 * time.Minute

// loadViews asks sshd -T -C about every account sshd can be asked
// about: once per connection in viewConns, and once with only the
// account (sshdconf.AccountView); an account no Match block tells apart
// from one already asked shares that one's views. Accounts left when
// the time budget is spent are recorded in v.unasked.
func (v *verifier) loadViews(ctx context.Context, blocks []*matchBlock) error {
	v.views = map[string][]map[string]string{}
	names := v.sshdNames()
	same := v.viewClasses(names, blocks)
	budget := v.e.ViewBudget
	if budget == 0 {
		budget = viewBudget
	}
	start := time.Now()
	for i, n := range names {
		if rep, ok := same[n]; ok && rep != n {
			if vs, ok := v.views[rep]; ok {
				v.views[n] = vs
			} else {
				v.unasked = append(v.unasked, n)
			}
			continue
		}
		if i > 0 && time.Since(start) > budget {
			v.unasked = append(v.unasked, n)
			continue
		}
		vs := make([]map[string]string, 3)
		for i, c := range viewConns {
			c.User, c.LPort = n, v.sshdPort()
			m, err := sshdconf.EffectiveAt(ctx, v.e.Sys, c)
			if err != nil {
				return err
			}
			vs[i] = m
		}
		m, err := sshdconf.AccountView(ctx, v.e.Sys, n)
		if err != nil {
			return err
		}
		vs[viewBase] = m
		v.views[n] = vs
	}
	if direct := countDirect(same); direct < len(names) {
		v.add(lvInfo, fmt.Sprintf("sshd -T -C: %d of %d accounts asked directly, the other %d through an account no Match block tells apart from them (same groups, same result for every Match User pattern)",
			direct, len(names), len(names)-direct), "", "")
	}
	if len(v.unasked) > 0 {
		v.addGated(lvOpen, fmt.Sprintf("sshd -T -C: %d of %d accounts examined within %s; the other %d were not: %s",
			len(names)-len(v.unasked), len(names), budget, len(v.unasked), shortList(v.unasked, 10)),
			"the findings below judge the accounts not examined by sshd's global view only; a Match block for them is not seen",
			"examine one by hand: sshd -T -C user=NAME")
	}
	for _, a := range v.accounts {
		if !slices.Contains(names, a.name) {
			v.unasked = append(v.unasked, a.name)
			v.addFor(a.gated, lvOpen, "sshd -T -C: account "+a.name+" cannot be asked about: sshd -C takes no name with a comma, = or blank",
				"the findings below judge "+a.name+" by sshd's global view only; a Match block for it is not seen",
				"rename the account, or check its Match blocks by hand")
		}
	}
	return nil
}

// shortList names the first n of names and how many more there are.
func shortList(names []string, n int) string {
	if len(names) <= n {
		return strings.Join(names, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(names[:n], ", "), len(names)-n)
}

// equivalenceMin is the number of accounts from which sshd is asked
// once per class of accounts no Match block can tell apart: each
// sshd -T run costs milliseconds, and a host may have thousands.
const equivalenceMin = 200

// viewClasses maps each name to the first name whose sshd view stands
// for it: with the connection fixed, a Match block sees an account only
// through User criteria (its name) and Group criteria (its groups).
// It returns nil, so that every account is asked, below
// equivalenceMin accounts, when part of sshd's files could not be
// read, or when a Group criterion exists and groups may come from
// elsewhere than /etc/group.
func (v *verifier) viewClasses(names []string, blocks []*matchBlock) map[string]string {
	if len(names) < equivalenceMin || len(v.textProblems) > 0 {
		return nil
	}
	var users []string
	groupCrit := false
	for _, b := range blocks {
		for _, c := range b.crit() {
			switch c.Key {
			case "user":
				users = append(users, c.Arg)
			case "group":
				groupCrit = true
			}
		}
	}
	if groupCrit && !v.groupsFromFiles() {
		return nil
	}
	gs := v.groups()
	out := map[string]string{}
	first := map[string]string{}
	for _, n := range names {
		a := v.account(n)
		var sig strings.Builder
		for _, u := range users {
			sig.WriteString(strconv.FormatBool(matchList(n, u)))
		}
		if groupCrit {
			if a.gid < 0 {
				out[n] = n
				continue
			}
			for _, g := range gs {
				if g.gid == a.gid || slices.Contains(g.members, n) {
					sig.WriteString("|" + g.name)
				}
			}
		}
		k := sig.String()
		if _, ok := first[k]; !ok {
			first[k] = n
		}
		out[n] = first[k]
	}
	return out
}

func countDirect(same map[string]string) int {
	if same == nil {
		return math.MaxInt
	}
	n := 0
	for k, rep := range same {
		if k == rep {
			n++
		}
	}
	return n
}

// view is one set of settings sshd may apply to an account's logins:
// sshd's own answer (sshd -T -C), or, when wide, the most permissive
// value any Match block on the connection could give the account,
// keyword by keyword (loadWide).
type view struct {
	m    map[string]string
	wide bool
	note string              // for a wide view: the blocks it rests on
	alt  map[string][]string // for a wide view: every candidate of Every keys
}

// viewsOf is every view of the account: sshd's answers, then the
// most permissive one, so that an account is judged by the most
// permissive of them. An account sshd was not asked about gets the
// global view.
func (v *verifier) viewsOf(name string) []view {
	var out []view
	vs, ok := v.views[name]
	if !ok {
		vs = []map[string]string{v.global}
	}
	for _, m := range vs {
		out = append(out, view{m: m})
	}
	if w, ok := v.wide[name]; ok {
		out = append(out, w)
	}
	return out
}

// sshdViews are sshd's own answers for the account.
func (v *verifier) sshdViews(name string) []map[string]string {
	if vs, ok := v.views[name]; ok {
		return vs
	}
	return []map[string]string{v.global}
}

// listKeys accumulate over the lines of a block, as sshd's
// AllowUsers and the like do.
var listKeys = []string{"allowusers", "denyusers", "allowgroups", "denygroups"}

// value is what the block sets for key k, as sshd -T would print it;
// repeated list lines accumulate, otherwise the first line wins.
func (b *matchBlock) value(k string) (string, bool) {
	var vals []string
	for _, s := range b.sets {
		if s.key == k {
			vals = append(vals, s.value)
		}
	}
	switch {
	case len(vals) == 0:
		return "", false
	case slices.Contains(listKeys, k):
		return sshdconf.Normalize(k, strings.Join(vals, " ")), true
	}
	return sshdconf.Normalize(k, vals[0]), true
}

// firstSeq is the reading position of the block's first line for key
// k, the one sshd takes; ok is false when the block does not set k.
func (b *matchBlock) firstSeq(k string) (int, bool) {
	for _, s := range b.sets {
		if s.key == k {
			return s.seq, true
		}
	}
	return 0, false
}

// sureFor reports whether sshd applies a block with these criteria
// (those of the blocks it is included from as well) to every login
// of a, whatever the connection: each is "all", a User list holding
// "*" without negation, or, for an account from /etc/passwd on a host
// with no other account source, a User list a's name matches. sshd
// matches User against the name the client sends, and a directory
// service may resolve other spellings to the same account. Group and
// Version are never sure.
func (v *verifier) sureFor(crit []criterion, a account) bool {
	for _, c := range crit {
		switch {
		case c.Key == "all":
		case c.Key != "user":
			return false
		case everyName(c.Arg):
		case a.directory || v.unseenAccounts() || !matchList(a.name, c.Arg):
			return false
		// sshd matches no pattern of 1023 bytes or more.
		case slices.ContainsFunc(strings.Split(c.Arg, ","), func(p string) bool { return len(p) >= 1023 }):
			return false
		}
	}
	return len(crit) > 0
}

// everyName reports a pattern list that matches every name: it holds
// "*" and no negation.
func everyName(list string) bool {
	pats := strings.Split(list, ",")
	return slices.Contains(pats, "*") && !slices.ContainsFunc(pats, func(p string) bool { return strings.HasPrefix(p, "!") })
}

// unseenAccounts reports that accounts or group memberships can come
// from elsewhere than /etc/passwd and /etc/group, so logins may reach
// accounts check-setup did not examine.
func (v *verifier) unseenAccounts() bool {
	return len(v.foreignSources("passwd")) > 0 || len(v.foreignSources("group")) > 0 || v.getentErr != nil
}

// unseenMayMatch reports whether a block may apply to a login of an
// account check-setup did not examine. A User list of plain names of
// accounts in /etc/passwd does not, when /etc/passwd is the first
// passwd source: sshd matches the name sent, and that name resolves
// to the local account.
func (v *verifier) unseenMayMatch(crit []criterion) bool {
	if !v.unseenAccounts() || neverMatches(crit) {
		return false
	}
	srcs, ok := v.nssSources("passwd")
	filesFirst := ok && len(srcs) > 0 && srcs[0] == "files"
	for _, c := range crit {
		if c.Key != "user" || !filesFirst {
			continue
		}
		local := !slices.ContainsFunc(strings.Split(c.Arg, ","), func(p string) bool {
			return strings.ContainsAny(p, "*?!") || !slices.ContainsFunc(v.accounts, func(a account) bool { return a.name == p && !a.directory })
		})
		if local {
			return false
		}
	}
	return true
}

// loadCutoffs finds, for every account sshd was asked about and every
// keyword a Match block sets, the reading position of the first line
// for it in a block sshd applies to every login of the account. sshd
// takes a keyword's first value among the blocks a connection matches
// (servconf.c: a field once set is not set again), so a line read
// after it never decides the account's logins. Allow and Deny lists
// accumulate over blocks and have no cutoff. A cutoff is kept only
// when sshd's view of the account alone agrees with it; unreadable
// files leave none.
func (v *verifier) loadCutoffs(blocks []*matchBlock) {
	v.cutoff = map[string]map[string]int{}
	if len(v.textProblems) > 0 {
		return
	}
	gs := v.groups()
	for _, a := range v.accounts {
		vs, ok := v.views[a.name]
		if !ok {
			continue
		}
		cut := map[string]int{}
		var fixed []*matchBlock // blocks that do not depend on the connection
		for _, b := range blocks {
			if !b.connDependent() && v.mayMatch(b.crit(), a, gs) {
				fixed = append(fixed, b)
			}
		}
		for _, b := range fixed {
			if !v.sureFor(b.crit(), a) {
				continue
			}
			for _, st := range b.sets {
				if _, done := cut[st.key]; done || slices.Contains(listKeys, st.key) {
					continue
				}
				seq, _ := b.firstSeq(st.key)
				// sshd's view of the account alone must be one of the
				// values the blocks up to this line give.
				agrees := false
				for _, f := range fixed {
					if fs, ok := f.firstSeq(st.key); ok && fs <= seq {
						val, _ := f.value(st.key)
						agrees = agrees || val == sshdconf.Normalize(st.key, vs[viewBase][st.key])
					}
				}
				if agrees {
					cut[st.key] = seq
				}
			}
		}
		v.cutoff[a.name] = cut
	}
}

// shadowed reports whether sshd never takes the block's value for key
// k for a: a block applied to every login of a sets k earlier.
func (v *verifier) shadowed(b *matchBlock, a account, k string) bool {
	c, ok := v.cutoff[a.name][k]
	seq, sets := b.firstSeq(k)
	return ok && sets && seq > c
}

// widens reports whether the block sets anything the most permissive
// view takes up: a login keyword, or an access keyword with an order.
func (b *matchBlock) widens() bool {
	return slices.ContainsFunc(b.sets, func(s matchSetting) bool {
		return s.class == sshdconf.Login || sshdconf.Ordered(s.key)
	})
}

// loadWide builds, for every account a connection-dependent block may
// match, one view with the most permissive value for each keyword
// among sshd's answers for the account and every value such a block
// sets (sshdconf.Widest). It may combine values no single connection
// gets: that can only report a way in, never hide one, whatever the
// order of the blocks and whichever of them a connection matches.
func (v *verifier) loadWide(blocks []*matchBlock) {
	v.wide = map[string]view{}
	gs := v.groups()
	for _, a := range v.accounts {
		vs, ok := v.views[a.name]
		if !ok {
			continue
		}
		var mine []*matchBlock
		keys := map[string]bool{}
		for _, b := range blocks {
			if !b.connDependent() || !b.widens() || !v.mayMatch(b.crit(), a, gs) {
				continue
			}
			for _, s := range b.sets {
				if !v.shadowed(b, a, s.key) {
					keys[s.key] = true
					if !slices.Contains(mine, b) {
						mine = append(mine, b)
					}
				}
			}
		}
		if len(mine) == 0 {
			continue
		}
		w := view{m: maps.Clone(vs[viewBase]), wide: true, alt: map[string][]string{}}
		var from []*matchBlock
		for _, k := range slices.Sorted(maps.Keys(keys)) {
			var exact, vals []string
			for _, m := range vs {
				exact = append(exact, sshdconf.Normalize(k, m[k]))
			}
			vals = append(vals, exact...)
			var setBy []*matchBlock
			for _, b := range mine {
				if val, ok := b.value(k); ok && !v.shadowed(b, a, k) {
					vals = append(vals, val)
					setBy = append(setBy, b)
				}
			}
			got := sshdconf.Widest(k, vals)
			if sshdconf.OrderOf(k) == sshdconf.Every || !sshdconf.Ordered(k) {
				if c := sshdconf.Candidates(k, vals); len(c) > 1 {
					w.alt[k] = c
				}
			}
			if !slices.Contains(exact, got) || len(w.alt[k]) > 0 {
				for _, b := range setBy {
					if !slices.Contains(from, b) {
						from = append(from, b)
					}
				}
			}
			w.m[k] = got
		}
		if len(from) == 0 {
			from = mine
		}
		w.note = wideNote(from)
		v.wide[a.name] = w
	}
}

// wideNote names the blocks a finding from the most permissive view
// rests on.
func wideNote(from []*matchBlock) string {
	var at []string
	for _, b := range from {
		at = append(at, b.where())
	}
	if len(at) == 1 {
		return " for connections the Match block at " + at[0] + " matches (" + wideWhat + ")"
	}
	return " for connections the Match blocks at " + strings.Join(at, ", ") + " match (" + wideWhat + ")"
}

const wideWhat = "the most permissive value any Match block on the connection could give; not evaluated by sshd"

// anyView reports whether f holds for one of the account's views: an
// account is judged by its most permissive one.
func (v *verifier) anyView(name string, f func(map[string]string) bool) bool {
	ok, _ := v.anyViewNote(name, f)
	return ok
}

// anyViewNote is anyView, and when only the most permissive view makes
// f hold, a note naming the blocks it rests on for the finding's text.
func (v *verifier) anyViewNote(name string, f func(map[string]string) bool) (bool, string) {
	for _, w := range v.viewsOf(name) {
		if f(w.m) {
			return true, w.note
		}
	}
	return false, ""
}

// bouncerSettings are the keywords and values the bouncer's drop-in
// sets; a command without its last argument %U is the valid
// four-argument form.
func (v *verifier) bouncerSettings() map[string]string {
	m := map[string]string{}
	for _, l := range v.block.Lines() {
		if k, val, ok := strings.Cut(l, " "); ok && !strings.HasPrefix(k, "#") {
			m[strings.ToLower(k)] = val
		}
	}
	return m
}

func bouncerValue(k, want, got string) bool {
	return got == want || (strings.HasSuffix(k, "command") && got == strings.TrimSuffix(want, " %U"))
}

// commandFindings reports gated accounts for which one of sshd's views
// does not hand logins to the bouncer: those logins follow another
// command or file, and the bouncer never decides them. It returns those
// accounts.
func (v *verifier) commandFindings(blocks []*matchBlock) map[string]bool {
	want := v.bouncerSettings()
	gs := v.groups()
	bad := map[string]bool{}
	for _, a := range v.accounts {
		vs, ok := v.views[a.name]
		if !a.gated || !ok {
			continue
		}
		v.wideCommands(a, want)
		var diffs []string
		cert, key := false, false
		seen := make([]bool, len(vs))
		for _, k := range slices.Sorted(maps.Keys(want)) {
			if !bouncerValue(k, want[k], v.global[k]) {
				continue // the global finding names it
			}
			for i, m := range vs {
				if bouncerValue(k, want[k], m[k]) {
					continue
				}
				seen[i] = true
				d := fmt.Sprintf("%s is %q", k, m[k])
				if !slices.Contains(diffs, d) {
					diffs = append(diffs, d)
				}
				if strings.Contains(k, "keys") {
					key = true
				} else {
					cert = true
				}
			}
		}
		if len(diffs) == 0 {
			continue
		}
		bad[a.name] = true
		var at []string
		for _, b := range blocks {
			if !v.mayMatch(b.crit(), a, gs) {
				continue
			}
			if slices.ContainsFunc(b.sets, func(s matchSetting) bool { _, ok := want[s.key]; return ok }) {
				at = append(at, b.where())
			}
		}
		what := "certificate and key"
		switch {
		case !key:
			what = "certificate"
		case !cert:
			what = "key"
		}
		text := "sshd: the bouncer does not decide " + what + " logins for " + a.name + ": " + strings.Join(diffs, ", ")
		if !slices.Contains(seen, false) {
			// every view
		} else {
			var for_ []string
			for i, s := range seen {
				if s {
					for_ = append(for_, viewNames[i])
				}
			}
			text += " " + strings.Join(for_, " and ")
		}
		if len(at) > 0 {
			text += "; set at " + strings.Join(at, ", ")
		}
		v.addGated(lvError, text, "a Match block hands "+a.name+"'s "+what+" logins to something other than the bouncer; holding a place has nothing to do with who gets in",
			"remove those keywords from the Match block that sets them for "+a.name+" (sshd -T -C user="+a.name+",addr=ADDRESS shows them); then "+v.reloadFix())
	}
	return bad
}

// wideCommands reports, for a gated account, every command, user or
// principals file a Match block on the connection could hand its
// logins to instead of the bouncer's: each candidate is examined.
func (v *verifier) wideCommands(a account, want map[string]string) {
	w, ok := v.wide[a.name]
	if !ok {
		return
	}
	var diffs []string
	for _, k := range slices.Sorted(maps.Keys(want)) {
		if !bouncerValue(k, want[k], v.global[k]) {
			continue
		}
		cands := w.alt[k]
		if len(cands) == 0 {
			cands = []string{w.m[k]}
		}
		for _, c := range cands {
			if !bouncerValue(k, want[k], c) && !slices.ContainsFunc(v.views[a.name], func(m map[string]string) bool { return m[k] == c }) {
				diffs = append(diffs, fmt.Sprintf("%s %q", k, c))
			}
		}
	}
	if len(diffs) > 0 {
		v.addGated(lvOpen, "sshd: the bouncer may not decide the logins of "+a.name+strings.TrimSuffix(w.note, ")")+"): "+strings.Join(diffs, ", "),
			"a Match block on the connection hands "+a.name+"'s logins to another command or file; holding a place has nothing to do with who gets in there",
			"remove those keywords from the block; then "+v.reloadFix())
	}
}

// accountDiffs reports the Match blocks that decide accounts whatever
// the connection: where sshd's view with only the account (User and
// Group blocks) differs from the global view in a login setting. One
// finding per difference, naming every account it holds for. A
// difference between the connection views and that view which no
// connection-dependent block in the text explains is reported as
// unexplained. It returns the accounts with a difference that loosens.
func (v *verifier) accountDiffs(blocks []*matchBlock, cmdBad map[string]bool) map[string]bool {
	gs := v.groups()
	want := v.bouncerSettings()
	loose := map[string]bool{}
	type diff struct {
		names        []string
		sets         []matchSetting
		at           []string
		gated, loose bool
	}
	var order, connOrder []string
	diffs := map[string]*diff{}
	conns := map[string]*diff{}
	for _, a := range v.accounts {
		vs, ok := v.views[a.name]
		if !ok {
			continue
		}
		byConn := map[string]bool{}
		for _, b := range blocks {
			if b.connDependent() && v.mayMatch(b.crit(), a, gs) {
				for _, s := range b.sets {
					byConn[s.key] = true
				}
			}
		}
		base := vs[viewBase]
		keys := slices.Sorted(maps.Keys(base))
		var ds, cds []string
		var sets []matchSetting
		isLoose, connLoose, pubkeyOff := false, false, false
		for _, k := range keys {
			if sshdconf.KeywordClass(k) != sshdconf.Login {
				continue
			}
			if _, isCmd := want[k]; isCmd && a.gated {
				continue // commandFindings
			}
			for _, i := range []int{viewLocal, viewRemote} {
				if c := vs[i][k]; c != base[k] && !byConn[k] {
					d := fmt.Sprintf("%s %s (%s: %s)", k, c, viewNames[i], base[k])
					if !slices.Contains(cds, d) {
						cds = append(cds, d)
					}
					connLoose = connLoose || v.loosens(k, c)
				}
			}
			if base[k] == v.global[k] {
				continue
			}
			if k == "pubkeyauthentication" && base[k] == "no" && a.gated {
				pubkeyOff = true
				continue
			}
			ds = append(ds, strings.TrimSpace(k+" "+base[k]))
			sets = append(sets, matchSetting{keyword: k, key: k, value: base[k]})
			isLoose = isLoose || v.loosens(k, base[k])
		}
		if pubkeyOff {
			v.add(lvWarn, a.name+": PubkeyAuthentication is no whatever the connection: holders can never log in as "+a.name,
				"the bouncer admits holders by certificate or key only, and sshd offers neither for "+a.name,
				"remove PubkeyAuthentication no from the Match block that sets it for "+a.name+"; then "+v.reloadFix())
		}
		if len(cds) > 0 {
			key := strings.Join(cds, ", ")
			d := conns[key]
			if d == nil {
				d = &diff{}
				conns[key] = d
				connOrder = append(connOrder, key)
			}
			d.names = append(d.names, a.name)
			d.gated = d.gated || a.gated
			d.loose = d.loose || connLoose
			if connLoose {
				loose[a.name] = true
			}
		}
		if len(ds) == 0 {
			continue
		}
		var at []string
		for _, b := range blocks {
			if b.connDependent() || !v.mayMatch(b.crit(), a, gs) {
				continue
			}
			if slices.ContainsFunc(b.sets, func(s matchSetting) bool { return slices.Contains(ds, strings.TrimSpace(s.key+" "+base[s.key])) }) {
				at = append(at, b.where())
			}
		}
		// Narrowing is one line whoever it concerns.
		key := fmt.Sprintf("%s|%v|%v", strings.Join(ds, ", "), a.gated && isLoose, isLoose)
		d := diffs[key]
		if d == nil {
			d = &diff{sets: sets, at: at, gated: a.gated, loose: isLoose}
			diffs[key] = d
			order = append(order, key)
		}
		d.names = append(d.names, a.name)
		if isLoose {
			loose[a.name] = true
		}
	}
	for _, key := range order {
		d := diffs[key]
		var ds []string
		for _, s := range d.sets {
			ds = append(ds, s.String())
		}
		who := "account " + d.names[0] + " is"
		if len(d.names) > 1 {
			who = "accounts " + strings.Join(d.names, ", ") + " are"
		}
		text := who + " decided by a Match block (sshd -T -C user=" + d.names[0] + "): " + strings.Join(ds, ", ")
		if len(d.at) > 0 {
			text += "; set at " + strings.Join(d.at, ", ")
		}
		names := strings.Join(d.names, ", ")
		switch {
		case !d.loose:
			v.add(lvInfo, text, "it only narrows what sshd accepts for "+names, "")
		case d.gated:
			v.addGated(lvOpen, text, methodsMeans(d.sets, names), lockoutNote+
				"\nremove those keywords from the block, or narrow it to accounts the bouncer does not gate; then "+v.reloadFix())
		default:
			v.add(lvInfo, text, names+" is not an account the bouncer opens to holders; whoever the block admits logs in as "+
				names+" without holding a place: "+methodsMeans(d.sets, names), "nothing, if this is intended")
		}
	}
	for _, key := range connOrder {
		d := conns[key]
		text := "sshd applies other login settings to some connections than to others (accounts " + strings.Join(d.names, ", ") + "): " + key
		means := "a block that depends on the connection, which check-setup did not find in the files, decides these logins; it cannot be confirmed with sshd -T for every address"
		switch {
		case !d.loose:
			v.add(lvInfo, text, means, "")
		case d.gated:
			v.addGated(lvOpen, text, means, lockoutNote+"\nfind the Match block that sets them (sshd -T -C user="+d.names[0]+
				",host=NAME,addr=ADDRESS) and remove them; then "+v.reloadFix())
		default:
			v.add(lvOpen, text, means, "nothing, if this is intended")
		}
	}
	return loose
}

// connLoginBlock reports a block sshd -T cannot be asked about for
// every connection that sets a keyword deciding logins.
func (v *verifier) connLoginBlock(b *matchBlock) bool {
	return b.connDependent() && !neverMatches(b.crit()) && len(b.of(sshdconf.Login)) > 0
}

// onlyNarrows reports a block whose every login setting is, by the
// keyword's order, at or below what each account it may match gets
// otherwise (sshd's view of the account alone): it can close a way
// in, never open one. When unsure (a keyword without an order, a
// value that cannot be compared) it does not.
func (v *verifier) onlyNarrows(b *matchBlock) bool {
	gs := v.groups()
	login := b.of(sshdconf.Login)
	for _, s := range login {
		if !sshdconf.Ordered(s.key) {
			return false
		}
	}
	narrows := func(bases []map[string]string, a *account) bool {
		for _, s := range login {
			if a != nil && v.shadowed(b, *a, s.key) {
				continue
			}
			val, _ := b.value(s.key)
			for _, m := range bases {
				if sshdconf.Loosens(s.key, val, m[s.key]) {
					return false
				}
			}
		}
		return true
	}
	matched := false
	for _, a := range v.accounts {
		if !v.mayMatch(b.crit(), a, gs) {
			continue
		}
		matched = true
		if !narrows(v.sshdViews(a.name), &a) {
			return false
		}
	}
	// An account check-setup did not examine is judged by the global
	// view, with no block shadowing the values.
	if v.unseenMayMatch(b.crit()) && !narrows([]map[string]string{v.global}, nil) {
		return false
	}
	return matched || narrows([]map[string]string{v.global}, nil)
}

// opensFor reports whether one of the block's login settings may
// decide a's logins: one that a block applied to every login of a
// does not set earlier.
func (v *verifier) opensFor(b *matchBlock, a account) bool {
	return slices.ContainsFunc(b.of(sshdconf.Login), func(s matchSetting) bool { return !v.shadowed(b, a, s.key) })
}

// connectionFindings reports what sshd -T cannot answer for every
// connection: each Match block whose criteria depend on the connection
// (or are not known) and that sets a keyword deciding who logs in or
// how, open when it may loosen what an account gets otherwise, info
// when it provably only narrows; also User and Group blocks that loosen
// and match no local account, and the places in the files check-setup
// could not read or understand. Every such setting is listed after the
// summary (notEvaluated).
func (v *verifier) connectionFindings(blocks []*matchBlock) {
	gs := v.groups()
	n := 0
	blockAt := map[int]string{} // finding index: the block it is about
	from, where := len(v.out), ""
	mark := func() {
		for i := from; i < len(v.out) && where != ""; i++ {
			blockAt[i] = where
		}
	}
	for _, p := range v.textProblems {
		n++
		v.notEval = append(v.notEval, p.Where+": "+p.What)
		v.addGated(lvOpen, p.Where+": "+p.What+"; the settings there cannot be confirmed with sshd -T",
			"check-setup cannot tell which logins they apply to; a Match block there may let logins past the bouncer",
			"make the file readable, or fix the line named; then: sshd -t")
	}
	for _, b := range blocks {
		crit := b.crit()
		conn, unknown := connectionCriteria(crit)
		login, access := b.of(sshdconf.Login), b.of(sshdconf.Access)
		var names []string
		var matched []account
		gated := false
		for _, a := range v.accounts {
			if v.mayMatch(crit, a, gs) {
				names = append(names, a.name)
				matched = append(matched, a)
				gated = gated || (a.gated && v.opensFor(b, a))
			}
		}
		unseen := v.unseenMayMatch(crit)
		gated = gated || (unseen && len(login) > 0)
		text := "the Match block at " + b.where()
		mark()
		from, where = len(v.out), b.where()
		switch {
		case neverMatches(crit):
			if len(b.sets) > 0 {
				v.add(lvInfo, text+" never matches: a pattern list of only negated patterns matches nothing",
					"sshd applies none of its settings", "")
			}
			continue
		case len(conn)+len(unknown) == 0:
			if len(login) == 0 || len(names) > 0 || invalidUser(crit) || !slices.ContainsFunc(login, func(s matchSetting) bool { return v.loosens(s.key, s.value) }) {
				// sshd -T -C user=NAME shows it for every account it matches.
				continue
			}
			n++
			v.addGated(lvOpen, text+" sets "+joinSets(login)+": it matches no local account",
				"accounts from a directory service (sss, LDAP) cannot be seen by check-setup; "+methodsMeans(login, "the accounts it matches"),
				v.blockFix(b, true))
			continue
		case len(login) == 0 && len(unknown) > 0:
			n++
			v.add(lvWarn, text+": it uses a criterion check-setup does not know ("+strings.Join(unknown, ", ")+")",
				"check-setup cannot tell which logins it applies to; it sets no keyword that decides logins",
				"check the block by hand")
			continue
		case len(login) == 0 && len(access) > 0:
			v.add(lvInfo, text+" sets "+joinSets(access)+" for the connections it matches: what a login may do there depends on the connection; not evaluated",
				"these settings do not decide who logs in", "")
			continue
		case len(login) == 0:
			continue
		}
		var shadow []shadowedSetting
		if len(unknown) == 0 && !unseen {
			shadow = v.shadowedSettings(b, login, matched)
		}
		n++
		if len(shadow) == len(login) {
			v.add(lvInfo, text+" sets "+joinSets(login)+": it changes no login",
				shadowNote(shadow), "")
			continue
		}
		why := "it depends on the connection (" + strings.Join(conn, ", ") + ")"
		if len(unknown) > 0 {
			why = "it uses a criterion check-setup does not know (" + strings.Join(unknown, ", ") + ")"
		}
		var effective []matchSetting
		for _, s := range login {
			if !slices.ContainsFunc(shadow, func(sh shadowedSetting) bool { return sh.setting == s }) {
				v.notEval = append(v.notEval, fmt.Sprintf("%s line %d: %s", s.file, s.line, s))
				effective = append(effective, s)
			}
		}
		who := "accounts it can match: " + shortList(names, 8)
		if len(names) == 0 {
			who = "it matches no local account"
		}
		if unseen {
			who += ", and accounts check-setup cannot see"
		}
		text += " sets " + joinSets(login) + ": cannot be evaluated for every connection: " + why + "; " + who
		if len(unknown) == 0 && (len(names) > 0 || unseen) && v.onlyNarrows(b) {
			v.add(lvInfo, text, joinMeans("it only narrows what sshd accepts: each setting admits no more than the accounts get without it", shadowNote(shadow)), "")
			continue
		}
		means := joinMeans(methodsMeans(effective, "the connections it matches")+
			"; check-setup judged each account by the most permissive value any Match block on the connection could give", shadowNote(shadow))
		fix := "make these settings the same for every connection, or check by hand which connections the block matches: sshd -T -C user=NAME,host=HOST,addr=ADDRESS,lport=PORT"
		if gated || len(unknown) > 0 || len(names) == 0 {
			v.addGated(lvOpen, text, means, lockoutNote+"\n"+fix+"; then "+v.reloadFix())
		} else {
			v.add(lvOpen, text, "not opened to holders by the bouncer; "+means, "nothing, if this is intended; otherwise "+fix)
		}
	}
	mark()
	v.compactBlocks(blockAt)
	if n == 0 {
		v.add(lvOK, "Match blocks: none that depends on the connection sets a keyword that decides logins", "", "")
	}
}

// shadowedSetting is a login setting of a connection-dependent block
// that changes no login: for the accounts in shadowed an earlier block
// applied to all their logins sets the keyword, and the others the
// block may match get the same value without it.
type shadowedSetting struct {
	setting  matchSetting
	shadowed []string
	same     []string
}

// shadowedSettings are the login settings of b that change no login of
// the accounts it may match, at least one of which is shadowed. Lists
// accumulate over blocks and never qualify; the caller excludes blocks
// that may match accounts check-setup did not examine.
func (v *verifier) shadowedSettings(b *matchBlock, login []matchSetting, matched []account) []shadowedSetting {
	var out []shadowedSetting
	for _, s := range login {
		if slices.Contains(listKeys, s.key) {
			continue
		}
		val, _ := b.value(s.key)
		sh := shadowedSetting{setting: s}
		ok := len(matched) > 0
		for _, a := range matched {
			switch {
			case v.shadowed(b, a, s.key):
				sh.shadowed = append(sh.shadowed, a.name)
			case !slices.ContainsFunc(v.sshdViews(a.name), func(m map[string]string) bool {
				return sshdconf.Normalize(s.key, m[s.key]) != val
			}):
				sh.same = append(sh.same, a.name)
			default:
				ok = false
			}
		}
		if ok && len(sh.shadowed) > 0 {
			out = append(out, sh)
		}
	}
	return out
}

// shadowNote says why each shadowed setting changes no login.
func shadowNote(shadow []shadowedSetting) string {
	var parts []string
	for _, sh := range shadow {
		p := sh.setting.keyword + " cannot take effect for " + strings.Join(sh.shadowed, ", ") +
			": an earlier Match block sets it for every login of theirs, and sshd keeps the first value it gets"
		if len(sh.same) > 0 {
			p += "; " + strings.Join(sh.same, ", ") + " get the same value without it"
		}
		parts = append(parts, p)
	}
	return strings.Join(parts, "; ")
}

// compactBlocks gives a block finding whose level, means and fix an
// earlier block finding already printed a reference to that one
// instead: a host with many blocks would repeat them for each.
func (v *verifier) compactBlocks(blockAt map[int]string) {
	first := map[string]string{}
	for _, i := range slices.Sorted(maps.Keys(blockAt)) {
		f := &v.out[i]
		if f.Means == "" && f.Fix == "" {
			continue
		}
		key := fmt.Sprintf("%s|%v|%s|%s", f.Level, f.Gated, f.Means, f.Fix)
		if w, ok := first[key]; ok {
			f.Means, f.Fix = "as for the Match block at "+w+" above", ""
			continue
		}
		first[key] = blockAt[i]
	}
}

func joinSets(sets []matchSetting) string {
	var out []string
	for _, s := range sets {
		out = append(out, s.String())
	}
	return strings.Join(out, ", ")
}

// unconditional qualifies an ok line about logins by what check-setup
// could not evaluate: connection-dependent Match blocks, accounts not
// asked about, and start options of sshd it could not determine.
func (v *verifier) unconditional(text string) string {
	var q []string
	if v.connLogin {
		q = append(q, "for connections the Match blocks above do not match")
	}
	if len(v.unasked) > 0 {
		q = append(q, fmt.Sprintf("for the accounts examined (%d were not)", len(v.unasked)))
	}
	if !v.start.known() {
		q = append(q, "as far as sshd's files say (its start options are not known: see above)")
	}
	if len(q) == 0 {
		return text
	}
	return text + " " + strings.Join(q, ", ")
}

// methodNames says which login methods a keyword hands to a block.
var methodNames = map[string]string{
	"passwordauthentication":          "password",
	"kbdinteractiveauthentication":    "keyboard-interactive",
	"permitemptypasswords":            "empty-password",
	"pamservicename":                  "password and keyboard-interactive",
	"hostbasedauthentication":         "hostbased",
	"ignorerhosts":                    "hostbased",
	"gssapiauthentication":            "GSSAPI",
	"kerberosauthentication":          "Kerberos password",
	"authorizedkeysfile":              "key (from the files it names)",
	"authorizedprincipalsfile":        "certificate (from the principals file it names)",
	"authorizedprincipalscommand":     "certificate",
	"authorizedprincipalscommanduser": "certificate",
	"authorizedkeyscommand":           "key",
	"authorizedkeyscommanduser":       "key",
}

// filterKeys decide which logins sshd accepts at all, not who decides
// them: a certificate login they let through still reaches the
// bouncer's commands.
var filterKeys = []string{"authenticationmethods", "allowusers", "denyusers", "allowgroups",
	"denygroups", "permitrootlogin", "revokedkeys"}

// methodsMeans names the login methods that follow the block's
// settings instead of the bouncer.
func methodsMeans(sets []matchSetting, who string) string {
	var ms []string
	filter := false
	for _, s := range sets {
		if m, ok := methodNames[s.key]; ok && !slices.Contains(ms, m) {
			ms = append(ms, m)
		}
		filter = filter || slices.Contains(filterKeys, s.key)
	}
	var out []string
	if len(ms) > 0 {
		out = append(out, strings.Join(ms, ", ")+" logins for "+who+" are decided by the block's settings, not by the places their users hold; the bouncer is never asked")
	}
	if filter {
		out = append(out, "which logins sshd accepts for "+who+" is decided by the block's settings: certificate logins still reach the bouncer, logins by other methods sshd offers do not")
	}
	if len(out) == 0 {
		return "who gets in follows the block"
	}
	return strings.Join(out, "; ")
}

// blockFix removes a block's login keywords; removing one that turns
// passwords on can end the administrator's own way in.
func (v *verifier) blockFix(b *matchBlock, note bool) string {
	f := fmt.Sprintf("remove those keywords from the block at %s line %d, or narrow it to accounts the bouncer does not gate; then %s",
		b.File, b.Line, v.reloadFix())
	if note {
		return lockoutNote + "\n" + f
	}
	return f
}

// expandKeysPath applies sshd's tokens to an AuthorizedKeysFile
// entry; a relative path is taken from the home directory.
func expandKeysPath(pat string, a account) string {
	var b strings.Builder
	for i := 0; i < len(pat); i++ {
		if pat[i] != '%' || i+1 == len(pat) {
			b.WriteByte(pat[i])
			continue
		}
		i++
		switch pat[i] {
		case '%':
			b.WriteByte('%')
		case 'h':
			b.WriteString(a.home)
		case 'u':
			b.WriteString(a.name)
		case 'U':
			b.WriteString(strconv.Itoa(a.uid))
		default:
			return ""
		}
	}
	p := b.String()
	if !filepath.IsAbs(p) {
		if a.home == "" {
			return ""
		}
		p = filepath.Join(a.home, p)
	}
	return p
}

func keyType(tok string) bool {
	for _, p := range []string{"ssh-", "ecdsa-", "sk-ssh-", "sk-ecdsa-", "rsa-sha2-"} {
		if strings.HasPrefix(tok, p) {
			return true
		}
	}
	return false
}

// optionsEnd returns the length of the leading options of an
// authorized_keys line: up to the first blank outside quotes.
func optionsEnd(s string) int {
	quoted := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			if quoted {
				i++
			}
		case '"':
			quoted = !quoted
		case ' ', '\t':
			if !quoted {
				return i
			}
		}
	}
	return len(s)
}

func hasCertAuthority(opts string) bool { return hasOption(opts, "cert-authority") }

// hasOption reports an authorized_keys option by name, with or
// without a value (command="...").
func hasOption(opts, name string) bool {
	_, ok := optionValue(opts, name)
	return ok
}

// optionValue returns the value of an authorized_keys option, quotes
// removed and \" unescaped, and whether the option is there.
func optionValue(opts, name string) (string, bool) {
	quoted, start := false, 0
	for i := 0; i <= len(opts); i++ {
		if i < len(opts) && opts[i] == '\\' && quoted {
			i++
			continue
		}
		if i < len(opts) && opts[i] == '"' {
			quoted = !quoted
		}
		if i == len(opts) || (opts[i] == ',' && !quoted) {
			o, val, _ := strings.Cut(opts[start:i], "=")
			if strings.EqualFold(o, name) {
				val = strings.TrimSuffix(strings.TrimPrefix(val, `"`), `"`)
				return strings.ReplaceAll(val, `\"`, `"`), true
			}
			start = i + 1
		}
	}
	return "", false
}

// messageOnly reports a key whose forced command only prints a message
// and ends, and that forwards no port, as cloud images give root to
// point at the account to use: it gives neither a shell nor a tunnel.
func messageOnly(opts string) bool {
	cmd, ok := optionValue(opts, "command")
	if !ok || strings.ContainsAny(cmd, "`|&<>$()") {
		return false
	}
	noFwd := hasOption(opts, "no-port-forwarding") || (hasOption(opts, "restrict") && !hasOption(opts, "port-forwarding"))
	if !noFwd {
		return false
	}
	for _, st := range strings.Split(cmd, ";") {
		f := strings.Fields(st)
		if len(f) > 0 && !slices.Contains([]string{"echo", "printf", "sleep", "exit"}, f[0]) {
			return false
		}
	}
	return true
}

// keyLines are the lines of an authorized_keys file that carry a key,
// as sshd reads them: blank and "#" lines skipped, options before the
// key.
type keyLines struct {
	keys    int   // keys, cert-authority lines not counted
	forced  int   // of them with a forced command
	message int   // of them that only print a message (messageOnly)
	caLines []int // numbers of the cert-authority lines
}

func authorizedKeys(data []byte) keyLines {
	var k keyLines
	for i, raw := range strings.Split(string(data), "\n") {
		s := strings.TrimLeft(raw, " \t")
		if s == "" || s[0] == '#' {
			continue
		}
		first := strings.Fields(s)[0]
		opts := ""
		if !keyType(first) {
			end := optionsEnd(s)
			opts = s[:end]
			rest := strings.Fields(s[end:])
			if len(rest) == 0 || !keyType(rest[0]) {
				continue
			}
		}
		switch {
		case hasCertAuthority(opts):
			k.caLines = append(k.caLines, i+1)
		case hasOption(opts, "command"):
			k.keys++
			k.forced++
			if messageOnly(opts) {
				k.message++
			}
		default:
			k.keys++
		}
	}
	return k
}

// rootRefuses reports whether PermitRootLogin in m keeps a login to
// a (uid 0) by method out: "password" (also keyboard-interactive and
// Kerberos passwords), "publickey", "hostbased" or "gssapi". Under
// forced-commands-only a key with a forced command still logs in; the
// caller counts those. An unknown value refuses nothing.
func rootRefuses(m map[string]string, a account, method string) bool {
	if a.uid != 0 {
		return false
	}
	switch m["permitrootlogin"] {
	case "no":
		return true
	case "without-password", "prohibit-password":
		return method == "password"
	case "forced-commands-only":
		return method != "publickey"
	}
	return false
}

// forcedOnly reports whether every view lets a log in by key only
// with a forced command.
func forcedOnly(views []view, a account) bool {
	return a.uid == 0 && !slices.ContainsFunc(views, func(w view) bool {
		return w.m["permitrootlogin"] != "forced-commands-only"
	})
}

// accountLabel names an account in findings: system accounts say so.
func accountLabel(a account) string {
	if a.uid > 0 && a.uid < 1000 {
		return "system account " + a.name
	}
	return a.name
}

// forwarding says what an account without a shell can still do: a
// session needs a shell, port forwarding (ssh -N -L) does not.
func (v *verifier) forwarding(a account) string {
	if a.uid < 0 || loginShell(a.shell) {
		return ""
	}
	forbidden := !v.anyView(a.name, func(m map[string]string) bool {
		f := strings.ToLower(m["allowtcpforwarding"])
		return f != "no" && f != "remote" && !strings.EqualFold(m["permitopen"], "none")
	})
	if forbidden {
		return a.name + " has no shell, and sshd forbids port forwarding for it"
	}
	n := a.name + " has no shell, but port forwarding (ssh -N -L) works: sshd allows it"
	if v.anyView(a.name, func(m map[string]string) bool { fc := m["forcecommand"]; return fc != "" && fc != "none" }) {
		n += " (ForceCommand does not stop it)"
	}
	return n
}

// ungated is the finding for a way in to an account the bouncer does
// not gate: open, but not failing --strict, since it may be intended.
func (v *verifier) ungated(a account, text, means, fix string) {
	lv := lvOpen
	if a.name == "root" {
		lv = lvInfo // the administrators' own way in
	}
	f := "nothing, if this is intended"
	if fix != "" && a.name != "root" {
		f += "; otherwise " + fix
	}
	v.add(lv, text, a.name+" is not an account the bouncer opens to holders; "+means, f)
}

func joinMeans(parts ...string) string {
	var out []string
	for _, p := range parts {
		if p != "" {
			out = append(out, p)
		}
	}
	return strings.Join(out, "; ")
}

// keysFrom is where sshd reads an account's keys in the views that
// admit key logins: each AuthorizedKeysFile pattern, and the note
// for a pattern only views laid over from a block give.
type keysFrom struct {
	pats  []string
	notes map[string]string
}

func (v *verifier) keysFrom(a account) (k keysFrom, refused bool) {
	k.notes = map[string]string{}
	exact := map[string]bool{}
	refused = true
	for _, w := range v.viewsOf(a.name) {
		m := w.m
		if m["pubkeyauthentication"] == "no" || v.refuses(m, a) || rootRefuses(m, a, "publickey") {
			continue
		}
		refused = false
		for _, p := range strings.Fields(m["authorizedkeysfile"]) {
			if !slices.Contains(k.pats, p) {
				k.pats = append(k.pats, p)
			}
			if !w.wide {
				exact[p] = true
			} else {
				k.notes[p] = w.note
			}
		}
	}
	for p := range k.notes {
		if exact[p] {
			delete(k.notes, p)
		}
	}
	if refused {
		for _, w := range v.viewsOf(a.name) {
			for _, p := range strings.Fields(w.m["authorizedkeysfile"]) {
				if !slices.Contains(k.pats, p) {
					k.pats = append(k.pats, p)
				}
			}
		}
	}
	return k, refused
}

// 6. authorized_keys, for every account in /etc/passwd
func (v *verifier) authorizedKeysFiles() {
	if v.sshdErr != nil {
		return
	}
	found, files := false, false
	for _, a := range v.accounts {
		if a.uid < 0 {
			continue
		}
		from, refused := v.keysFrom(a)
		label := accountLabel(a)
		fwd := v.forwarding(a)
		for _, pat := range from.pats {
			if strings.EqualFold(pat, "none") {
				continue
			}
			files = true
			p := expandKeysPath(pat, a)
			if p == "" {
				continue
			}
			data, err := os.ReadFile(v.root() + p)
			if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
				continue
			}
			if err != nil {
				found = true
				v.unreadable(a, p, err)
				continue
			}
			kl := authorizedKeys(data)
			if kl.keys+len(kl.caLines) == 0 {
				continue
			}
			found = true
			if why := v.strictModesIgnore(a, p); why != "" {
				v.add(lvInfo, fmt.Sprintf("%s has keys in %s, which sshd ignores: %s (StrictModes yes)", label, p, why),
					"once the owner or mode is corrected, whoever holds one of these keys logs in as "+a.name+" without the bouncer",
					"nothing, if this is intended; otherwise remove the file")
				continue
			}
			keys := kl.keys - kl.message
			onlyForced := forcedOnly(v.viewsOf(a.name), a)
			if onlyForced {
				keys = kl.forced - kl.message
			}
			note := from.notes[pat]
			if refused || keys+kl.message+len(kl.caLines) == 0 {
				v.add(lvInfo, fmt.Sprintf("%s has keys in %s, which sshd does not accept now (PubkeyAuthentication, AllowUsers, DenyUsers, AllowGroups, DenyGroups or PermitRootLogin)", label, p),
					"", "nothing, if this is intended; otherwise remove the file")
				continue
			}
			if kl.message > 0 {
				v.add(lvInfo, fmt.Sprintf("%s has %s in %s whose forced command only prints a message and ends, with port forwarding off", label, plural(kl.message, "key"), p),
					"such a key (as cloud images give root, to name the account to use) opens neither a shell nor a tunnel", "nothing, if this is intended")
			}
			if keys > 0 {
				text := fmt.Sprintf("%s can log in with the keys in %s (%s)", label, p, plural(keys, "key"))
				if onlyForced {
					text += " with a forced command (PermitRootLogin forced-commands-only)"
				}
				text += note
				means := "whoever holds one logs in as " + a.name + " without the bouncer"
				if a.gated {
					v.addGated(lvOpen, text, joinMeans(means+", holding a place or not; the bouncer is never asked", fwd),
						lockoutNote+"\nremove the keys that are not meant to bypass the bouncer: edit "+p+
							"\nan administrator's key that should log in without a place belongs in bypass_keys in "+v.cfgPath+
							" (by fingerprint: ssh-keygen -lf "+p+"), not in "+p)
				} else {
					v.ungated(a, text, joinMeans("these keys are its own way in, never checked against places", fwd), "remove "+p)
				}
			}
			for _, n := range kl.caLines {
				text := fmt.Sprintf("certificates signed by the CA in %s line %d log in as %s without the bouncer%s", p, n, a.name, note)
				means := fmt.Sprintf("a certificate signed by this CA logs in as %s without the principals command, so the bouncer never decides it", a.name)
				fix := fmt.Sprintf("delete line %d of %s; a CA belongs in TrustedUserCAKeys", n, p)
				if a.gated {
					v.addGated(lvOpen, text, joinMeans(means, fwd), fix)
				} else {
					v.ungated(a, text, joinMeans(means, fwd), fix)
				}
			}
		}
	}
	switch {
	case found:
	case !files && !slices.ContainsFunc(strings.Fields(v.global["authorizedkeysfile"]), func(p string) bool { return !strings.EqualFold(p, "none") }):
		v.add(lvOK, v.unconditional("authorized_keys: sshd reads no authorized_keys file (AuthorizedKeysFile none)"+v.scopeNote()), "", "")
	default:
		v.add(lvOK, v.unconditional("authorized_keys: no account "+v.inPasswd()+" has an active line in "+v.global["authorizedkeysfile"]+v.scopeNote()), "", "")
	}
}

// strictModesIgnore says why sshd, under StrictModes yes, ignores the
// keys file p of a (misc.c safe_path): the file, or a directory above
// it up to the home directory or /, is owned by neither root nor the
// account, or writable by group or others. It is "" when sshd reads
// the file, and when that cannot be told: a link on the way (sshd
// judges the resolved path), or what cannot be examined.
func (v *verifier) strictModesIgnore(a account, p string) string {
	if v.global["strictmodes"] != "yes" || a.uid < 0 || v.e.Stat == nil {
		return ""
	}
	home := filepath.Clean(a.home)
	if a.home == "" || v.linkOnPath(p) || v.linkOnPath(home) {
		return ""
	}
	why := func(q, what string) (string, bool) {
		uid, _, mode, err := v.e.Stat(v.root() + q)
		switch {
		case err != nil:
			return "", true
		case mode.Perm()&0o022 != 0:
			return "the " + what + " is writable by group or others", false
		case uid != 0 && int64(uid) != int64(a.uid):
			return fmt.Sprintf("the %s is owned by uid %d, neither root nor %s", what, uid, a.name), false
		}
		return "", false
	}
	if w, unsure := why(p, "file"); w != "" || unsure {
		return w
	}
	for d := filepath.Dir(p); ; d = filepath.Dir(d) {
		if w, unsure := why(d, "directory "+d); w != "" || unsure {
			return w
		}
		if d == home || d == "/" {
			return ""
		}
	}
}

// linkOnPath reports whether p or a directory above it is a symbolic
// link, or cannot be examined; a path that does not exist has none.
func (v *verifier) linkOnPath(p string) bool {
	for q := p; q != "/" && q != "."; q = filepath.Dir(q) {
		fi, err := os.Lstat(v.root() + q)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil || fi.Mode()&fs.ModeSymlink != 0:
			return true
		}
	}
	return false
}

// withNotes lists names, each run of names with the same note
// followed by it once.
func withNotes(names []string, notes map[string]string) string {
	var out []string
	for i := 0; i < len(names); {
		j := i + 1
		for j < len(names) && notes[names[j]] == notes[names[i]] {
			j++
		}
		out = append(out, strings.Join(names[i:j], ", ")+notes[names[i]])
		i = j
	}
	return strings.Join(out, "; ")
}

func plural(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

// unreadable reports a file of the account's that check-setup could
// not read: sshd reads it as the user (root squashed by NFS, FUSE
// without allow_root), so what it holds is unknown, not absent.
func (v *verifier) unreadable(a account, p string, err error) {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		err = pe.Err
	}
	text := fmt.Sprintf("%s: cannot read %s: %v; sshd reads it as the user", accountLabel(a), p, err)
	means := "check-setup cannot tell whether it holds keys that log in as " + a.name + " without the bouncer"
	fix := "make it readable by root, or read it as " + a.name + ": " + v.setprivAs(a.name) + "cat " + p
	v.addFor(a.gated, lvOpen, text, means, fix)
}

// lockoutNote comes before every fix that can end the administrator's
// own way in.
const lockoutNote = "first make sure you can log in with a key or an exempt certificate"

func yes(m map[string]string, k string) bool { return m[k] == "yes" }

// methodOn reports whether method k is on for the account's logins on
// its own: AuthenticationMethods requiring a key everywhere takes the
// method's own way in away.
func methodOn(m map[string]string, k string) bool {
	return yes(m, k) && !methodsNeedKey(m["authenticationmethods"])
}

// 7. passwords, for every account in /etc/passwd
func (v *verifier) passwords() {
	if v.sshdErr != nil {
		return
	}
	var onG, onN []string
	notes := map[string]string{}
	keyAlso := false
	for _, a := range v.accounts {
		if a.directory {
			continue // their passwords cannot be seen: directoryFinding
		}
		pwOn := func(m map[string]string) bool {
			return yes(m, "passwordauthentication") || yes(m, "kbdinteractiveauthentication") ||
				yes(m, "challengeresponseauthentication")
		}
		admits := func(m map[string]string) bool {
			return pwOn(m) && !methodsNeedKey(m["authenticationmethods"]) && !v.refuses(m, a) && !rootRefuses(m, a, "password")
		}
		on, note := v.anyViewNote(a.name, admits)
		switch {
		case on && a.gated:
			onG, notes[a.name] = append(onG, a.name), note
		case on:
			onN, notes[a.name] = append(onN, a.name), note
		case v.anyView(a.name, pwOn):
			keyAlso = true
		}
	}
	switch {
	case len(onG)+len(onN) == 0 && keyAlso:
		v.add(lvOK, v.unconditional("password logins: a key is required as well (AuthenticationMethods), or sshd refuses the account"+v.scopeNote()), "", "")
		return
	case len(onG)+len(onN) == 0:
		v.add(lvOK, v.unconditional("password logins: off for every account in /etc/passwd"+v.scopeNote()), "", "")
		return
	}
	named := func(names []string) string { return withNotes(names, notes) }
	// has lists who has a password, each run of names followed by the
	// connections where password logins are on, when only some are.
	has := func(names []string) string {
		var out []string
		for i := 0; i < len(names); {
			j := i + 1
			for j < len(names) && notes[names[j]] == notes[names[i]] {
				j++
			}
			g := strings.Join(names[i:j], ", ") + " has a password"
			if j-i > 1 {
				g = strings.Join(names[i:j], ", ") + " have a password"
			}
			if n := notes[names[i]]; n != "" {
				g += ", and password logins are on" + n
			}
			out = append(out, g)
			i = j
		}
		return strings.Join(out, "; ")
	}
	fix := lockoutNote + "\nthen, in a file in /etc/ssh/sshd_config.d that sorts before the others:\n" +
		"PasswordAuthentication no\nKbdInteractiveAuthentication no\nthen: " + v.reloadFix()
	const text = "password logins are not seen by the bouncer"
	data, err := os.ReadFile(v.root() + "/etc/shadow")
	if err != nil {
		v.addGated(lvWarn, text+"; /etc/shadow could not be read",
			"password logins are on for "+named(append(onG, onN...))+"; an account with a password logs in with it, holding a place or not", fix)
		return
	}
	hashes := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		if f := strings.Split(line, ":"); len(f) >= 2 {
			hashes[f[0]] = f[1]
		}
	}
	with := func(names []string) []string {
		var out []string
		for _, n := range names {
			h, ok := hashes[n]
			empty := v.anyView(n, func(m map[string]string) bool { return yes(m, "permitemptypasswords") })
			if ok && ((h == "" && empty) || (h != "" && h[0] != '!' && h[0] != '*')) {
				out = append(out, n)
			}
		}
		return out
	}
	if wn := with(onN); len(wn) > 0 {
		v.add(lvOpen, text+" for accounts it does not gate: "+has(wn),
			"they are not accounts the bouncer opens to holders; whoever knows the password logs in without a place",
			"nothing, if this is intended; otherwise "+fix+v.lockFix(wn))
	}
	if len(onG) == 0 {
		return
	}
	if wg := with(onG); len(wg) > 0 {
		v.addGated(lvOpen, text+": "+has(wg),
			"they log in with it, holding a place or not; the bouncer is never asked",
			fix+v.lockFix(wg))
		return
	}
	v.addGated(lvWarn, text+"; they are on for "+named(onG)+", and none of these has a password in /etc/shadow now",
		"a password set later, or an account sshd knows through PAM (sss, LDAP), logs in without a place", fix)
}

// lockFix is the other way to close password logins for names: lock
// the passwords, except root's, whose password is the console way in;
// for root the setting is PermitRootLogin.
func (v *verifier) lockFix(names []string) string {
	var lock []string
	root := false
	for _, n := range names {
		if v.account(n).uid == 0 {
			root = true
		} else {
			lock = append(lock, n)
		}
	}
	var f string
	if len(lock) > 0 {
		f += "\nor lock the passwords (after the check above): passwd -l " + strings.Join(lock, " ")
	}
	if root {
		f += "\nfor root, keep its password for the console: PermitRootLogin prohibit-password in that file instead, then: " + v.reloadFix()
	}
	return f
}

// otherMethods reports hostbased, GSSAPI and Kerberos logins, which
// call neither of the bouncer's commands.
func (v *verifier) otherMethods() {
	if v.sshdErr != nil {
		return
	}
	methods := []struct{ key, setting, name, means, root string }{
		{"hostbasedauthentication", "HostbasedAuthentication", "hostbased",
			"a user trusted through shosts.equiv or .shosts on a trusted host logs in without a key or certificate check by the bouncer", "hostbased"},
		{"gssapiauthentication", "GSSAPIAuthentication", "GSSAPI",
			"a Kerberos ticket for the account logs in; the bouncer is never asked", "gssapi"},
		{"kerberosauthentication", "KerberosAuthentication", "Kerberos password",
			"the account's password is checked against the Kerberos KDC; the bouncer is never asked", "password"},
	}
	any := false
	for _, mt := range methods {
		var onG, onN []string
		notes := map[string]string{}
		for _, a := range v.accounts {
			on, note := v.anyViewNote(a.name, func(m map[string]string) bool {
				return methodOn(m, mt.key) && !v.refuses(m, a) && !rootRefuses(m, a, mt.root)
			})
			notes[a.name] = note
			switch {
			case !on:
			case a.gated:
				onG = append(onG, a.name)
			default:
				onN = append(onN, a.name)
			}
		}
		fix := lockoutNote + "\nthen " + mt.setting + " no in a file in /etc/ssh/sshd_config.d that sorts before the others, and in any Match block that sets it; then " + v.reloadFix()
		if len(onG) > 0 {
			any = true
			v.addGated(lvOpen, mt.name+" logins are not seen by the bouncer: "+withNotes(onG, notes), mt.means, fix)
		}
		if len(onN) > 0 {
			any = true
			v.add(lvOpen, mt.name+" logins are not seen by the bouncer for accounts it does not gate: "+withNotes(onN, notes),
				mt.means, "nothing, if this is intended; otherwise "+fix)
		}
	}
	if !any {
		v.add(lvOK, v.unconditional("other login methods: hostbased, GSSAPI and Kerberos are off for every account "+v.inPasswd()+v.scopeNote()), "", "")
	}
	var noCA []string
	for _, a := range v.accounts {
		if a.gated && slices.ContainsFunc(v.sshdViews(a.name), func(m map[string]string) bool { return m["trustedusercakeys"] == "none" }) {
			noCA = append(noCA, a.name)
		}
	}
	if len(noCA) > 0 {
		v.add(lvWarn, "certificates: sshd trusts no CA for "+strings.Join(noCA, ", ")+" (TrustedUserCAKeys none)",
			"certificate logins to them are refused before the bouncer is asked",
			"TrustedUserCAKeys with your CA's public key, globally or in the Match block that sets none; then "+v.reloadFix())
	}
}

// reloadFix is how to make sshd read its files on this host.
func (v *verifier) reloadFix() string {
	switch u := v.sshdUnit; {
	case strings.HasSuffix(u, ".service"):
		return "sshd -t && systemctl reload " + u
	case u != "":
		return "sshd -t; nothing to reload: " + u + " starts sshd with the files as they are at the next connection"
	case install.Systemd(v.e.Sys):
		return "sshd -t, then start sshd: no sshd service or socket is active"
	}
	pf := v.global["pidfile"]
	if pf == "" || pf == "none" {
		pf = "/run/sshd.pid"
	}
	return "sshd -t && kill -HUP $(cat " + pf + ")"
}

// sshdFreshness tells that the findings come from the files, and
// compares the files sshd reads, and the directories they are read
// from, with the pid file the running master writes at every start
// and reload. A file deleted or renamed changes its directory's time;
// a file copied with its old time is not seen.
func (v *verifier) sshdFreshness() {
	v.add(lvInfo, "sshd settings are read from its files as they are now; the running sshd uses what it loaded at its last reload", "", "")
	pf := v.global["pidfile"]
	if pf == "" || pf == "none" {
		return
	}
	root := v.root()
	data, err := os.ReadFile(root + pf)
	if err != nil {
		return
	}
	pid := strings.TrimSpace(string(data))
	if comm, err := os.ReadFile(root + "/proc/" + pid + "/comm"); err != nil || strings.TrimSpace(string(comm)) != "sshd" {
		return
	}
	pfi, err := os.Stat(root + pf)
	if err != nil {
		return
	}
	var newer, dirs []string
	for _, f := range v.sshdFiles {
		if fi, err := os.Stat(root + f); err == nil && fi.ModTime().After(pfi.ModTime()) {
			newer = append(newer, f)
		}
	}
	for _, d := range v.sshdDirs {
		if fi, err := os.Stat(root + d); err == nil && fi.ModTime().After(pfi.ModTime()) {
			dirs = append(dirs, d)
		}
	}
	const limit = "; a file copied with its old modification time is not seen"
	switch {
	case len(newer)+len(dirs) == 0:
		v.add(lvInfo, "sshd: its files and the directories they are read from are not newer than its last reload (pid "+pid+"), as far as modification times show",
			"a file copied with its old modification time (cp -p, rsync -a) is not seen; a reload makes sure", v.reloadFix())
		return
	case len(newer) == 0:
		v.add(lvWarn, "sshd: files changed after sshd last loaded its configuration: a file was added, removed or renamed in "+strings.Join(dirs, ", "),
			"the running sshd (pid "+pid+") may still apply a file that is gone now; the findings below describe the files"+limit,
			v.reloadFix())
		return
	}
	text := "sshd: files changed after sshd last loaded its configuration: " + strings.Join(newer, ", ")
	if len(dirs) > 0 {
		text += "; a file was added, removed or renamed in " + strings.Join(dirs, ", ")
	}
	v.add(lvWarn, text,
		"the running sshd (pid "+pid+") may still apply what the files said before; the findings below describe the files"+limit,
		v.reloadFix())
}

// sshdMasters reports the options sshd is started with, which every
// sshd -T run used, or that they could not be determined or applied;
// and warns when more than one sshd accepts connections: only one
// configuration was examined.
func (v *verifier) sshdMasters() {
	st := v.start
	howTo := "look at how sshd is started: systemctl cat ssh.service (or sshd.service), the file its EnvironmentFile names (such as /etc/default/ssh), and the command line of the running sshd: tr '\\0' ' ' < /proc/PID/cmdline"
	switch {
	case st.start.Argv == nil && len(st.masters) < 2:
		v.addGated(lvOpen, "sshd: the options sshd is started with could not be determined: "+st.start.Why,
			"check-setup examined sshd as "+v.e.Sys.ConfigPath()+" configures it, without command line options; -f or -o options sshd is started with change what it applies, and the findings below do not show them",
			howTo)
	case st.failed != "":
		v.addGated(lvOpen, "sshd: "+st.says()+", and sshd -T fails with them: "+st.failed,
			"check-setup examined sshd without these options; the findings below do not show what they change, and sshd does not start again with them: a reload or restart stops it",
			"run sshd -T "+strings.Join(st.opts, " ")+" to see what it rejects, and fix that before the next reload")
	case len(st.opts) > 0:
		v.add(lvInfo, "sshd: "+st.says()+": every sshd -t and -T check-setup ran used them", "", "")
	}
	if len(st.extra) > 0 {
		v.addGated(lvOpen, "sshd: "+st.startedWith()+"options check-setup did not apply: "+strings.Join(st.extra, " "),
			"what that sshd applies to logins may differ from what is reported below",
			"look at its command line: "+st.start.From)
	}
	if len(st.masters) < 2 {
		return
	}
	var ids []string
	bad := false
	for _, u := range v.e.Sys.MasterUses(st.masters) {
		ids = append(ids, strconv.Itoa(u.PID))
		at := fmt.Sprintf("the sshd at pid %d (%s", u.PID, portsOf(v.e.Sys.ListenPorts(u.PID)))
		ms, _ := v.e.Sys.WithCmdline(u.Argv)
		if u.Argv != nil {
			at += ", configuration " + ms.ConfigPath()
		}
		at += ")"
		look := "look at it: tr '\\0' ' ' < /proc/" + strconv.Itoa(u.PID) + "/cmdline, and ss -tlnp for its ports"
		switch {
		case !u.Known:
			bad = true
			v.addGated(lvOpen, "sshd: it is unknown whether "+at+" reads the bouncer's drop-in: "+u.Why,
				"logins on its port may bypass the bouncer; check-setup examined only "+v.e.Sys.ConfigPath(), look)
		case !u.ReadsDropIn:
			bad = true
			v.addGated(lvOpen, "sshd: "+at+" does not read the bouncer's drop-in",
				"logins on its port bypass the bouncer: that sshd never asks it", look+"; include "+sshdconf.DropInDir+"/*.conf in its configuration, or stop it")
		case ms.Config != v.e.Sys.Config || !slices.Equal(settingArgs(ms.Args), settingArgs(v.e.Sys.Args)):
			bad = true
			v.addGated(lvOpen, "sshd: "+at+" reads the bouncer's drop-in, but with options check-setup did not examine: "+strings.Join(sshdOptions(ms), " "),
				"what it applies to logins on its port is not what the findings below describe",
				look+"; examine it with sshd -T "+strings.Join(sshdOptions(ms), " "))
		}
	}
	if !bad {
		v.add(lvInfo, fmt.Sprintf("sshd: %d sshd master processes run (pids %s); each reads the bouncer's drop-in with the configuration check-setup examined",
			len(st.masters), strings.Join(ids, ", ")), "", "")
	}
}

// settingArgs are the -o options of args: the ones that change what
// sshd applies to a login (a port does not).
func settingArgs(args []string) []string {
	var out []string
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-o" {
			out = append(out, args[i], args[i+1])
			i++
		}
	}
	return out
}

func portsOf(ports []int) string {
	switch len(ports) {
	case 0:
		return "port unknown"
	case 1:
		return "port " + strconv.Itoa(ports[0])
	}
	var ps []string
	for _, p := range ports {
		ps = append(ps, strconv.Itoa(p))
	}
	return "ports " + strings.Join(ps, ", ")
}

// refuses reports whether sshd keeps a out of every connection the
// view m stands for, before any method is tried.
func (v *verifier) refuses(m map[string]string, a account) bool {
	groups, sure, known := v.accountGroups(a)
	return accessRefused(m, a.name, groups, sure, known)
}

// accessRefused is sshd's allowed_user (auth.c) in its order: DenyUsers,
// AllowUsers, DenyGroups, AllowGroups. A USER@HOST entry applies only
// to connections from HOST, so it refuses nobody everywhere, and an
// AllowGroups miss counts only when groups lists every group of the
// account (known). DenyGroups counts only the groups in sure. In
// doubt the account is not refused.
func accessRefused(m map[string]string, name string, groups, sure []string, known bool) bool {
	for _, p := range strings.Fields(m["denyusers"]) {
		if u, host, at := cutLast(p, "@"); wildMatch(name, u) && (!at || host == "*") {
			return true
		}
	}
	if allow := strings.Fields(m["allowusers"]); len(allow) > 0 && !slices.ContainsFunc(allow, func(p string) bool {
		u, _, _ := cutLast(p, "@")
		return wildMatch(name, u)
	}) {
		return true
	}
	inAny := func(groups, pats []string) bool {
		return slices.ContainsFunc(groups, func(g string) bool {
			return slices.ContainsFunc(pats, func(p string) bool { return wildMatch(g, p) })
		})
	}
	if deny := strings.Fields(m["denygroups"]); len(deny) > 0 && inAny(sure, deny) {
		return true
	}
	allow := strings.Fields(m["allowgroups"])
	return known && len(allow) > 0 && !inAny(groups, allow)
}

func cutLast(s, sep string) (before, after string, found bool) {
	if i := strings.LastIndex(s, sep); i >= 0 {
		return s[:i], s[i+len(sep):], true
	}
	return s, "", false
}

// accountGroups are the names of a's primary and supplementary groups
// in /etc/group; known reports that no other source can add one. sure
// leaves out names whose gid another entry shares: sshd names a gid
// by getgrgid, which returns one of them only.
func (v *verifier) accountGroups(a account) (names, sure []string, known bool) {
	gids := map[int]int{}
	for _, g := range v.groups() {
		gids[g.gid]++
	}
	for _, g := range v.groups() {
		if g.gid == a.gid || slices.Contains(g.members, a.name) {
			names = append(names, g.name)
			if gids[g.gid] == 1 {
				sure = append(sure, g.name)
			}
		}
	}
	return names, sure, a.uid >= 0 && !a.directory && v.groupsFromFiles()
}

// systemAccounts reports another name for uid 0, and the system
// accounts with a login shell; their keys and passwords are reported
// with every other account's.
func (v *verifier) systemAccounts() {
	if v.sshdErr != nil {
		return
	}
	var shells []string
	for _, a := range v.accounts {
		switch {
		case a.uid == 0 && a.name != "root":
			v.add(lvOpen, "account "+a.name+" has user id 0, the same as root",
				"a login as "+a.name+" is a login as root, by whatever keys, password or Match block let it in",
				"nothing, if this is intended; otherwise, after making sure you can log in as root with a key or an exempt certificate, "+
					"remove its line with vipw (and vipw -s), or lock it: usermod --expiredate 1 "+a.name+" (sshd refuses an expired account)")
		case a.uid > 0 && a.uid < 1000 && !a.gated && loginShell(a.shell):
			shells = append(shells, a.name+" ("+a.shell+")")
		}
	}
	if len(shells) > 0 {
		v.add(lvInfo, "system accounts with a login shell: "+strings.Join(shells, ", "),
			"a password or a key added later logs in without the bouncer; a shell is not needed for port forwarding either",
			"nothing, if this is intended; otherwise: usermod -s /usr/sbin/nologin NAME")
	}
}
