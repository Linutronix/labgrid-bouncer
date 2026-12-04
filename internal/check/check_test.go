// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package check

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/Linutronix/labgrid-bouncer/internal/config"
	"github.com/Linutronix/labgrid-bouncer/internal/daemon"
	"github.com/Linutronix/labgrid-bouncer/internal/identity"
)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func b64(k ssh.PublicKey) string {
	return base64.StdEncoding.EncodeToString(k.Marshal())
}

// cert returns the certificate's type and base64 blob plus the
// fingerprint of the certified key.
func cert(t *testing.T, principals ...string) (typ, blob, fp string) {
	t.Helper()
	user := newSigner(t)
	c := &ssh.Certificate{
		Key:             user.PublicKey(),
		CertType:        ssh.UserCert,
		ValidPrincipals: principals,
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := c.SignCert(rand.Reader, newSigner(t)); err != nil {
		t.Fatal(err)
	}
	return c.Type(), b64(c), ssh.FingerprintSHA256(user.PublicKey())
}

func plain(t *testing.T) (typ, blob, fp, line string) {
	t.Helper()
	k := newSigner(t).PublicKey()
	return k.Type(), b64(k), ssh.FingerprintSHA256(k), k.Type() + " " + b64(k)
}

// fake scripts the daemon end of a pipe.
type fake struct {
	reply string // written back unless silent
	quiet bool   // read the request, never answer
	req   chan daemon.Request
	calls atomic.Int32
}

func (f *fake) dial(time.Duration) (net.Conn, error) {
	f.calls.Add(1)
	c, s := net.Pipe()
	go func() {
		defer s.Close()
		line, err := bufio.NewReader(s).ReadBytes('\n')
		if err != nil {
			return
		}
		var r daemon.Request
		_ = json.Unmarshal(line, &r)
		if f.req != nil {
			f.req <- r
		}
		if f.quiet {
			_, _ = io.Copy(io.Discard, s)
			return
		}
		_, _ = io.WriteString(s, f.reply)
	}()
	return c, nil
}

func allow() *fake { return &fake{reply: `{"allow":true,"reason":"holder"}` + "\n"} }
func deny() *fake  { return &fake{reply: `{"allow":false,"reason":"no"}` + "\n"} }

func env(f *fake) Env {
	return Env{
		PPID: 4242, PStart: 99, UID: 1000,
		Dial:    f.dial,
		Timeout: time.Second,
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

func TestExemptPrincipalNoDaemon(t *testing.T) {
	typ, blob, _ := cert(t, "alice", "admin")
	var dialed atomic.Int32
	e := Env{
		Cfg: config.Config{
			BypassPrincipals: []string{"admin"},
			ExemptAccounts:   []string{"root"},
		},
		Dial: func(time.Duration) (net.Conn, error) {
			dialed.Add(1)
			return nil, errors.New("down")
		},
	}
	got := Run("principals", "root", typ, blob, e)
	if got != "alice\nadmin\n" {
		t.Fatalf("got %q", got)
	}
	if dialed.Load() != 0 {
		t.Fatal("Dial called for an exempt principal")
	}
}

func TestExemptKeyNoDaemon(t *testing.T) {
	typ, blob, fp, line := plain(t)
	var dialed atomic.Int32
	e := Env{
		Cfg: config.Config{
			BypassKeys:     []string{fp},
			ExemptAccounts: []string{"root"},
		},
		Dial: func(time.Duration) (net.Conn, error) {
			dialed.Add(1)
			return nil, errors.New("down")
		},
	}
	if got := Run("keys", "root", typ, blob, e); got != line+"\n" {
		t.Fatalf("got %q, want %q", got, line+"\n")
	}
	if dialed.Load() != 0 {
		t.Fatal("Dial called for an exempt key")
	}
}

func TestHolderAdmitted(t *testing.T) {
	typ, blob, fp := cert(t, "alice", "extra")
	f := allow()
	f.req = make(chan daemon.Request, 1)
	got := Run("principals", "alice", typ, blob, env(f))
	if got != "alice\nextra\n" {
		t.Fatalf("got %q", got)
	}
	r := <-f.req
	if len(r.Names) != 2 || r.Names[0] != "alice" || r.Names[1] != "extra" ||
		r.Fingerprint != fp || r.PID != 4242 || r.Start != 99 {
		t.Fatalf("request %+v", r)
	}
}

func TestPlainKeyAdmittedKeysMode(t *testing.T) {
	typ, blob, fp, line := plain(t)
	f := allow()
	f.req = make(chan daemon.Request, 1)
	e := env(f)
	e.Users = usersFor(t, "alice", typ, blob)
	if got := Run("keys", "alice", typ, blob, e); got != line+"\n" {
		t.Fatalf("got %q", got)
	}
	r := <-f.req
	if len(r.Names) != 1 || r.Names[0] != "alice" || r.Fingerprint != fp {
		t.Fatalf("request %+v", r)
	}
}

func usersFor(t *testing.T, name, typ, blob string) *identity.Users {
	t.Helper()
	p := t.TempDir() + "/users"
	if err := writeFile(p, name+" "+typ+" "+blob+"\n"); err != nil {
		t.Fatal(err)
	}
	u, err := identity.LoadUsers(p)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestDaemonDenies(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	if got := Run("principals", "alice", typ, blob, env(deny())); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestDaemonDown(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	e := env(nil)
	e.Dial = func(time.Duration) (net.Conn, error) { return nil, errors.New("refused") }
	if got := Run("principals", "alice", typ, blob, e); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestDaemonSlow(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	e := env(&fake{quiet: true})
	e.Timeout = 100 * time.Millisecond
	start := time.Now()
	got := Run("principals", "alice", typ, blob, e)
	if got != "" {
		t.Fatalf("got %q", got)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestOneTimeLimitForDialAndExchange(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	quiet := &fake{quiet: true}
	var given time.Duration
	e := env(quiet)
	e.Timeout = 400 * time.Millisecond
	e.Dial = func(d time.Duration) (net.Conn, error) {
		given = d
		time.Sleep(300 * time.Millisecond) // a slow connect
		return quiet.dial(d)
	}
	start := time.Now()
	if got := Run("principals", "alice", typ, blob, e); got != "" {
		t.Fatalf("got %q", got)
	}
	if given <= 0 || given > e.Timeout {
		t.Fatalf("dial given %v", given)
	}
	if d := time.Since(start); d > 550*time.Millisecond {
		t.Fatalf("took %v, more than the one limit", d)
	}
}

func TestDaemonGarbage(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	for _, reply := range []string{
		"garbage\n",
		"[true]\n",
		"null\n",
		`{"allow":true}` + "\n" + `{"allow":true}` + "\n",
		`{"allow":true} x` + "\n",
		`{"allow":true}`, // no newline, then EOF
		`{"allow":"yes"}` + "\n",
		"",
		strings.Repeat("a", 70<<10) + "\n",
	} {
		if got := Run("principals", "alice", typ, blob, env(&fake{reply: reply})); got != "" {
			t.Errorf("reply %.30q: got %q", reply, got)
		}
	}
}

func TestRequirePrincipals(t *testing.T) {
	typ, blob, _ := cert(t, "alice", "lab")
	e := env(allow())
	e.Cfg.RequirePrincipals = []string{"lab"}
	if got := Run("principals", "alice", typ, blob, e); got != "alice\nlab\n" {
		t.Fatalf("with required principal: %q", got)
	}
	e = env(allow())
	e.Cfg.RequirePrincipals = []string{"lab", "other"}
	if got := Run("principals", "alice", typ, blob, e); got != "" {
		t.Fatalf("missing required principal: %q", got)
	}
	// Exempt administrators are decided before the requirement.
	e = env(allow())
	e.Cfg.RequirePrincipals = []string{"other"}
	e.Cfg.BypassPrincipals = []string{"alice"}
	if got := Run("principals", "alice", typ, blob, e); got != "alice\nlab\n" {
		t.Fatalf("exempt: %q", got)
	}
}

func TestRequiredPrincipalIsNotAName(t *testing.T) {
	typ, blob, _ := cert(t, "alice", "lab")
	f := allow()
	f.req = make(chan daemon.Request, 1)
	e := env(f)
	e.Cfg.RequirePrincipals = []string{"lab"}
	if got := Run("principals", "alice", typ, blob, e); got != "alice\nlab\n" {
		t.Fatalf("got %q", got)
	}
	if r := <-f.req; len(r.Names) != 1 || r.Names[0] != "alice" {
		t.Fatalf("names sent %v", r.Names)
	}
}

func TestRequiredPrincipalOpensNoAccount(t *testing.T) {
	typ, blob, _ := cert(t, "alice", "lab")
	f := allow()
	e := env(f)
	e.Cfg.RequirePrincipals = []string{"lab"}
	if got := Run("principals", "lab", typ, blob, e); got != "" {
		t.Fatalf("account named after a required principal: %q", got)
	}
	if f.calls.Load() != 0 {
		t.Fatal("daemon asked")
	}
}

func TestOnlyRequiredPrincipalsHasNoName(t *testing.T) {
	typ, blob, _ := cert(t, "lab")
	f := allow()
	e := env(f)
	e.Cfg.RequirePrincipals = []string{"lab"}
	e.Cfg.Accounts = []string{"labgrid"}
	if got := Run("principals", "labgrid", typ, blob, e); got != "" {
		t.Fatalf("got %q", got)
	}
	if f.calls.Load() != 0 {
		t.Fatal("daemon asked")
	}
}

func TestPlainKeyUnknownUser(t *testing.T) {
	typ, blob, _, _ := plain(t)
	f := allow()
	e := env(f)
	if got := Run("keys", "alice", typ, blob, e); got != "" {
		t.Fatalf("nil users: %q", got)
	}
	e.Users = usersFor(t, "alice", "ssh-ed25519", b64(newSigner(t).PublicKey()))
	if got := Run("keys", "alice", typ, blob, e); got != "" {
		t.Fatalf("unlisted key: %q", got)
	}
	if f.calls.Load() != 0 {
		t.Fatal("daemon contacted for a key without a name")
	}
}

func TestKeysModeWithCertificate(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	f := allow()
	if got := Run("keys", "alice", typ, blob, env(f)); got != "" {
		t.Fatalf("got %q", got)
	}
	if f.calls.Load() != 0 {
		t.Fatal("daemon contacted")
	}
}

func TestPrincipalsModeWithPlainKey(t *testing.T) {
	typ, blob, fp, _ := plain(t)
	e := env(allow())
	e.Cfg.BypassKeys = []string{fp}
	if got := Run("principals", "alice", typ, blob, e); got != "" {
		t.Fatalf("got %q", got)
	}
}

func TestZeroPrincipalsNeverAdmitted(t *testing.T) {
	typ, blob, _ := cert(t)
	f := allow()
	e := env(f)
	if got := Run("principals", "alice", typ, blob, e); got != "" {
		t.Fatalf("daemon would allow: %q", got)
	}
	e.Cfg.BypassPrincipals = []string{"admin"}
	if got := Run("principals", "alice", typ, blob, e); got != "" {
		t.Fatalf("exempt config: %q", got)
	}
	if f.calls.Load() != 0 {
		t.Fatal("daemon contacted")
	}
}

func TestControlCharacterPrincipal(t *testing.T) {
	for _, p := range []string{"alice\nadmin", "al\x00ice", "a\rb", "a\x7fb", ""} {
		typ, blob, _ := cert(t, "lab", p)
		e := env(allow())
		if got := Run("principals", "alice", typ, blob, e); got != "" {
			t.Errorf("%q: got %q", p, got)
		}
		e.Cfg.BypassPrincipals = []string{"lab"}
		e.Cfg.ExemptAccounts = []string{"root"}
		if got := Run("principals", "alice", typ, blob, e); got != "" {
			t.Errorf("%q exempt: got %q", p, got)
		}
	}
}

func TestBadModeAndMalformedKey(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	for _, mode := range []string{"", "other", "Principals"} {
		if got := Run(mode, "alice", typ, blob, env(allow())); got != "" {
			t.Errorf("mode %q: got %q", mode, got)
		}
	}
	trunc := blob[:len(blob)/2]
	for _, in := range [][2]string{
		{"", ""}, {"ssh-ed25519", "!!!"}, {typ, trunc}, {typ, ""},
	} {
		for _, mode := range []string{"principals", "keys"} {
			if got := Run(mode, "alice", in[0], in[1], env(allow())); got != "" {
				t.Errorf("%q %q %s: got %q", in[0], in[1], mode, got)
			}
		}
	}
}

func TestNilLogAndUsersTolerated(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	e := env(allow())
	e.Log = nil
	e.Timeout = 0
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("got %q", got)
	}
}

func writeFile(p, s string) error { return os.WriteFile(p, []byte(s), 0o600) }

func TestLoginMustBeOwnOrListedAccount(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	f := allow()
	e := env(f)
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("own account: %q", got)
	}
	f.calls.Store(0)
	for _, login := range []string{"root", "labgrid", "Alice", "bob", ""} {
		if got := Run("principals", login, typ, blob, e); got != "" {
			t.Errorf("login %q: got %q", login, got)
		}
	}
	if f.calls.Load() != 0 {
		t.Fatal("daemon asked for a refused login")
	}
	e.Cfg.Accounts = []string{"labgrid"}
	if got := Run("principals", "labgrid", typ, blob, e); got != "alice\n" {
		t.Fatalf("listed account: %q", got)
	}
	if got := Run("principals", "root", typ, blob, e); got != "" {
		t.Fatalf("unlisted account: %q", got)
	}
}

func TestLoginMatchesUserPartOfHolder(t *testing.T) {
	typ, blob, _ := cert(t, "laptop/alice")
	e := env(allow())
	if got := Run("principals", "alice", typ, blob, e); got != "laptop/alice\n" {
		t.Fatalf("got %q", got)
	}
	if got := Run("principals", "laptop", typ, blob, e); got != "" {
		t.Fatalf("host part: %q", got)
	}
	typ, blob, _ = cert(t, "laptop/")
	if got := Run("principals", "", typ, blob, e); got != "" {
		t.Fatalf("empty user part: %q", got)
	}
}

func TestPlainKeyLogin(t *testing.T) {
	typ, blob, _, line := plain(t)
	f := allow()
	e := env(f)
	e.Users = usersFor(t, "carol", typ, blob)
	if got := Run("keys", "carol", typ, blob, e); got != line+"\n" {
		t.Fatalf("own: %q", got)
	}
	f.calls.Store(0)
	if got := Run("keys", "root", typ, blob, e); got != "" {
		t.Fatalf("root: %q", got)
	}
	if f.calls.Load() != 0 {
		t.Fatal("daemon asked for a refused login")
	}
}

func TestExemptAnyLogin(t *testing.T) {
	typ, blob, _ := cert(t, "admin")
	e := env(allow())
	e.Cfg.BypassPrincipals = []string{"admin"}
	if got := Run("principals", "bob", typ, blob, e); got != "admin\n" {
		t.Fatalf("got %q", got)
	}
}

func TestUnsafeSeparatorPrincipals(t *testing.T) {
	for _, p := range []string{"a b", "a\tb", "a#b", "#"} {
		typ, blob, _ := cert(t, "lab", p)
		e := env(allow())
		if got := Run("principals", "lab", typ, blob, e); got != "" {
			t.Errorf("%q: got %q", p, got)
		}
		e.Cfg.BypassPrincipals = []string{"lab"}
		if got := Run("principals", "root", typ, blob, e); got != "" {
			t.Errorf("%q exempt: got %q", p, got)
		}
	}
}

func TestDaemonSlowDefaultTimeout(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	e := env(&fake{quiet: true})
	e.Timeout = 0
	start := time.Now()
	if got := Run("principals", "alice", typ, blob, e); got != "" {
		t.Fatalf("got %q", got)
	}
	if d := time.Since(start); d > 2500*time.Millisecond {
		t.Fatalf("took %v", d)
	}
}

func failDial(t *testing.T) func(time.Duration) (net.Conn, error) {
	return func(time.Duration) (net.Conn, error) {
		t.Error("daemon contacted")
		return nil, errors.New("must not dial")
	}
}

func TestUnknownKeysLeaveOnlyExemptions(t *testing.T) {
	ctyp, cblob, _ := cert(t, "admin")
	ptyp, pblob, pfp, pline := plain(t)
	htyp, hblob, _ := cert(t, "alice")
	var logb strings.Builder
	e := Env{
		Cfg: config.Config{
			BypassPrincipals: []string{"admin"},
			BypassKeys:       []string{pfp},
			ExemptAccounts:   []string{"root"},
		},
		UnknownKeys: []string{"require_principal"},
		PPID:        4242, PStart: 99, UID: 1000,
		Dial: failDial(t),
		Log:  slog.New(slog.NewTextHandler(&logb, nil)),
	}
	if got := Run("principals", "root", ctyp, cblob, e); got != "admin\n" {
		t.Errorf("exempt principal: %q", got)
	}
	if got := Run("keys", "root", ptyp, pblob, e); got != pline+"\n" {
		t.Errorf("exempt key: %q", got)
	}
	if got := Run("principals", "alice", htyp, hblob, e); got != "" {
		t.Errorf("ordinary holder: %q", got)
	}
	if !strings.Contains(logb.String(), "config has unknown keys") ||
		!strings.Contains(logb.String(), "require_principal") {
		t.Errorf("log %q", logb.String())
	}
}

func TestAccountRule(t *testing.T) {
	cases := []struct {
		login     string
		uid       int
		names     []string
		exempt    bool
		accounts  []string
		exemptAcc []string
		open      bool
	}{
		{"alice", 1000, []string{"alice"}, false, nil, nil, true},
		{"alice", 1000, []string{"laptop/alice"}, false, nil, nil, true},
		{"root", 0, []string{"root"}, false, nil, nil, false},
		{"root", 0, []string{"alice"}, false, []string{"root"}, nil, true},
		{"root", 0, []string{"admin"}, true, nil, nil, false},
		{"root", 0, []string{"admin"}, true, []string{"root"}, nil, true},
		{"bob", 1001, []string{"admin"}, true, nil, nil, true},
		{"root", 0, []string{"admin"}, true, nil, []string{"root"}, true},
		{"root", 0, []string{"alice"}, false, nil, []string{"root"}, false},
		{"daemon", 1, []string{"daemon"}, false, nil, nil, false},
		{"svc", 999, []string{"svc"}, false, nil, nil, false},
		{"nobody", 65534, []string{"nobody"}, false, nil, nil, false},
		{"alice", -1, []string{"alice"}, false, nil, nil, false},
		{"labgrid", 998, []string{"alice"}, false, []string{"labgrid"}, nil, true},
		{"bob", 1001, []string{"alice"}, false, nil, nil, false},
	}
	for _, c := range cases {
		typ, blob, _ := cert(t, c.names...)
		e := env(allow())
		e.UID = c.uid
		e.Cfg.Accounts = c.accounts
		e.Cfg.ExemptAccounts = c.exemptAcc
		if c.exempt {
			e.Cfg.BypassPrincipals = c.names
		}
		got := Run("principals", c.login, typ, blob, e)
		if (got != "") != c.open {
			t.Errorf("%+v: got %q", c, got)
		}
	}
}

func TestExemptKeyAsRootDenied(t *testing.T) {
	typ, blob, fp, _ := plain(t)
	e := env(allow())
	e.UID = 0
	e.Cfg.BypassKeys = []string{fp}
	if got := Run("keys", "root", typ, blob, e); got != "" {
		t.Fatalf("got %q", got)
	}
	e.Cfg.ExemptAccounts = []string{"root"}
	if got := Run("keys", "root", typ, blob, e); got == "" {
		t.Fatal("listed exempt account refused")
	}
}

func TestPrivilegedReasonLogged(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	for _, c := range []struct {
		login string
		uid   int
		want  string
	}{
		{"root", 0, "account root is privileged and not listed in accounts"},
		{"svc", 999, "account svc is privileged and not listed in accounts"},
		{"alice", -1, "account alice: user id unknown and not listed in accounts"},
	} {
		var logb strings.Builder
		e := env(allow())
		e.UID = c.uid
		e.Log = slog.New(slog.NewTextHandler(&logb, nil))
		if got := Run("principals", c.login, typ, blob, e); got != "" {
			t.Fatalf("%s: got %q", c.login, got)
		}
		if !strings.Contains(logb.String(), c.want) {
			t.Errorf("%s: log %q lacks %q", c.login, logb.String(), c.want)
		}
	}
}

func observeEnv(f *fake) Env {
	e := env(f)
	e.Cfg.Mode = "observe"
	return e
}

func logTo(e *Env) *strings.Builder {
	var b strings.Builder
	e.Log = slog.New(slog.NewTextHandler(&b, nil))
	return &b
}

func TestObserveKeysModeSendsNothing(t *testing.T) {
	typ, blob, _, _ := plain(t)
	f := allow()
	e := observeEnv(f)
	e.Users = usersFor(t, "alice", typ, blob)
	if got := Run("keys", "alice", typ, blob, e); got != "" {
		t.Fatalf("got %q", got)
	}
	if f.calls.Load() != 0 {
		t.Fatal("daemon contacted")
	}
}

func TestObserveNonHolderStillAdmitted(t *testing.T) {
	typ, blob, fp := cert(t, "alice")
	f := deny()
	f.req = make(chan daemon.Request, 1)
	e := observeEnv(f)
	logb := logTo(&e)
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("got %q", got)
	}
	r := <-f.req
	if !r.Observe || r.CheckDeny != "" || r.Login != "alice" || r.Fingerprint != fp ||
		len(r.Names) != 1 || r.Names[0] != "alice" || r.PID != 4242 || r.Start != 99 {
		t.Fatalf("request %+v", r)
	}
	for _, want := range []string{"mode=observe", "decision=deny"} {
		if !strings.Contains(logb.String(), want) {
			t.Errorf("log %q lacks %q", logb.String(), want)
		}
	}
}

// While the daemon does not know the host's name it refuses; observe
// mode still answers by the previous rule.
func TestObserveHostPendingPreviousRule(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	f := &fake{reply: `{"allow":false,"reason":"` + daemon.HostPending + `","mode":"observe"}` + "\n"}
	e := observeEnv(f)
	logb := logTo(&e)
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("got %q", got)
	}
	if !strings.Contains(logb.String(), "decision=deny") || !strings.Contains(logb.String(), daemon.HostPending) {
		t.Fatalf("log %q", logb.String())
	}
}

// A pending reply says nothing about the outcome: the daemon logs and
// journals that once settled, so the check must not call it a denial.
func TestObservePendingReplyLoggedAsPending(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	f := &fake{reply: `{"allow":false,"reason":"decision pending: waiting for a place change","mode":"observe","pending":true}` + "\n"}
	e := observeEnv(f)
	logb := logTo(&e)
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("got %q", got)
	}
	if !strings.Contains(logb.String(), "decision=pending") ||
		strings.Contains(logb.String(), "decision=deny") ||
		strings.Contains(logb.String(), "mode mismatch") {
		t.Fatalf("log %q", logb.String())
	}
}

func TestObserveAccountRuleReported(t *testing.T) {
	typ, blob, _ := cert(t, "root")
	f := allow()
	f.req = make(chan daemon.Request, 1)
	e := observeEnv(f)
	e.UID = 0
	if got := Run("principals", "root", typ, blob, e); got != "root\n" {
		t.Fatalf("got %q", got)
	}
	r := <-f.req
	if !r.Observe || r.CheckDeny != "account root is privileged and not listed in accounts" ||
		len(r.Names) != 1 || r.Names[0] != "root" {
		t.Fatalf("request %+v", r)
	}
}

func TestObserveRequiredPrincipalReported(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	f := allow()
	f.req = make(chan daemon.Request, 1)
	e := observeEnv(f)
	e.Cfg.RequirePrincipals = []string{"lab"}
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("got %q", got)
	}
	if r := <-f.req; r.CheckDeny != "missing required principal lab" {
		t.Fatalf("request %+v", r)
	}
}

func TestObservePrevRefusesSendsNothing(t *testing.T) {
	typ, blob, _ := cert(t, "bob")
	f := allow()
	e := observeEnv(f)
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("got %q", got)
	}
	if f.calls.Load() != 0 {
		t.Fatal("daemon contacted")
	}
}

func TestObserveExemptSendsNothing(t *testing.T) {
	typ, blob, _ := cert(t, "alice", "admin")
	f := allow()
	e := observeEnv(f)
	e.Cfg.BypassPrincipals = []string{"admin"}
	logb := logTo(&e)
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("got %q", got)
	}
	if f.calls.Load() != 0 {
		t.Fatal("daemon contacted")
	}
	if !strings.Contains(logb.String(), "decision=exempt") {
		t.Errorf("log %q", logb.String())
	}
}

func TestObserveDaemonDownOutputUnchanged(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	e := observeEnv(nil)
	e.Dial = func(time.Duration) (net.Conn, error) { return nil, errors.New("refused") }
	logb := logTo(&e)
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("got %q", got)
	}
	if !strings.Contains(logb.String(), "observation lost") {
		t.Errorf("log %q", logb.String())
	}
}

func TestObserveDaemonHungReturnsWithin2s(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	e := observeEnv(&fake{quiet: true})
	e.Timeout = 0
	start := time.Now()
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("got %q", got)
	}
	if d := time.Since(start); d >= 2*time.Second {
		t.Fatalf("took %v", d)
	}
}

func TestObserveUnparsableKeyStillPreviousRule(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	ptyp, pblob, _, _ := plain(t)
	for _, in := range [][2]string{
		{"ssh-ed25519", "!!!"}, {typ, blob[:len(blob)/2]}, {"", ""}, {ptyp, pblob},
	} {
		f := allow()
		if got := Run("principals", "alice", in[0], in[1], observeEnv(f)); got != "alice\n" {
			t.Errorf("%.20q: got %q", in[1], got)
		}
		if f.calls.Load() != 0 {
			t.Errorf("%.20q: daemon contacted", in[1])
		}
	}
}

func TestObserveUnknownSettingsStillPrevious(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	f := allow()
	f.req = make(chan daemon.Request, 1)
	e, base, _ := fileEnv(t, nil)
	mkfile(t, base+"/principals/alice", "alice\n")
	e.PPID, e.PStart, e.Dial, e.Timeout = 4242, 99, f.dial, time.Second
	e.UnknownKeys = []string{"require_principal"}
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("got %q", got)
	}
	if r := <-f.req; !r.Observe || !strings.Contains(r.CheckDeny, "require_principal") {
		t.Fatalf("request %+v", r)
	}
	// Without a previous file the unknown key may be one.
	e.Cfg.PreviousPrincipalsFile = ""
	if got := Run("principals", "alice", typ, blob, e); got != "" {
		t.Fatalf("no previous file: %q", got)
	}
}

func TestObservePanicStillPrints(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	e := observeEnv(nil)
	e.Dial = func(time.Duration) (net.Conn, error) { panic("dial") }
	logb := logTo(&e)
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("got %q", got)
	}
	if !strings.Contains(logb.String(), "panic") {
		t.Errorf("log %q", logb.String())
	}
}

func TestObserveInvalidPreviousFilePrintsNothing(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	f := allow()
	e := observeEnv(f)
	e.Cfg.PreviousPrincipalsFile = "/etc/ssh/principals/%h"
	logb := logTo(&e)
	if got := Run("principals", "alice", typ, blob, e); got != "" {
		t.Fatalf("got %q", got)
	}
	if !strings.Contains(logb.String(), "previous rule unknown") {
		t.Errorf("log %q", logb.String())
	}
	if f.calls.Load() != 0 {
		t.Fatal("daemon contacted")
	}
}

func TestObserveReplyModeMismatchLogged(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	for _, reply := range []string{
		`{"allow":false,"reason":"no","mode":"enforce"}`,
		`{"allow":false,"reason":"no"}`,
	} {
		e := observeEnv(&fake{reply: reply + "\n"})
		logb := logTo(&e)
		if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
			t.Fatalf("got %q", got)
		}
		if !strings.Contains(logb.String(), "mode mismatch") {
			t.Errorf("%s: log %q", reply, logb.String())
		}
	}
	e := observeEnv(&fake{reply: `{"allow":false,"reason":"no","mode":"observe"}` + "\n"})
	logb := logTo(&e)
	Run("principals", "alice", typ, blob, e)
	if strings.Contains(logb.String(), "mode mismatch") {
		t.Errorf("same mode: log %q", logb.String())
	}
}

func TestEnforceReplyModeMismatchLogged(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	f := &fake{reply: `{"allow":true,"reason":"holder","mode":"observe"}` + "\n",
		req: make(chan daemon.Request, 1)}
	e := env(f)
	logb := logTo(&e)
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("reply not used as it is: %q", got)
	}
	if !strings.Contains(logb.String(), "mode mismatch") {
		t.Errorf("log %q", logb.String())
	}
	if r := <-f.req; r.Observe || r.CheckDeny != "" || r.Login != "alice" {
		t.Errorf("request %+v", r)
	}
}

// TestObserveOutputIndependentOfDaemon runs enforce mode's login cases
// in observe mode against every kind of daemon: the answer is always
// the previous rule's.
func TestObserveOutputIndependentOfDaemon(t *testing.T) {
	cases := []struct {
		login    string
		uid      int
		names    []string
		exempt   bool
		accounts []string
		require  []string
		unknown  []string
	}{
		{"alice", 1000, []string{"alice"}, false, nil, nil, nil},
		{"alice", 1000, []string{"laptop/alice"}, false, nil, nil, nil},
		{"alice", 1000, []string{"alice", "lab"}, false, nil, []string{"lab"}, nil},
		{"alice", 1000, []string{"alice"}, false, nil, []string{"lab"}, nil},
		{"alice", 1000, []string{"alice"}, false, nil, nil, []string{"colour"}},
		{"alice", -1, []string{"alice"}, false, nil, nil, nil},
		{"root", 0, []string{"root"}, false, nil, nil, nil},
		{"root", 0, []string{"root", "admin"}, true, nil, nil, nil},
		{"root", 0, []string{"root"}, false, []string{"root"}, nil, nil},
		{"labgrid", 998, []string{"alice", "labgrid"}, false, []string{"labgrid"}, nil, nil},
		{"labgrid", 998, []string{"alice"}, false, []string{"labgrid"}, nil, nil},
		{"bob", 1001, []string{"alice"}, false, nil, nil, nil},
		{"bob", 1001, []string{"bob", "a b"}, false, nil, nil, nil},
		{"nobody", 65534, []string{"nobody"}, false, nil, nil, nil},
		{"a b", 1000, []string{"a b"}, false, nil, nil, nil},
		{"carol", 1002, nil, false, nil, nil, nil},
	}
	daemons := map[string]func() *fake{
		"allow":   allow,
		"deny":    deny,
		"garbage": func() *fake { return &fake{reply: "garbage\n"} },
		"hung":    func() *fake { return &fake{quiet: true} },
	}
	for _, c := range cases {
		typ, blob, _ := cert(t, c.names...)
		for dn, mk := range daemons {
			for _, down := range []bool{false, true} {
				e := observeEnv(mk())
				if down {
					e.Dial = func(time.Duration) (net.Conn, error) { return nil, errors.New("refused") }
				}
				e.Timeout = 50 * time.Millisecond
				e.UID = c.uid
				e.Cfg.Accounts = c.accounts
				e.Cfg.RequirePrincipals = c.require
				e.UnknownKeys = c.unknown
				if c.exempt {
					e.Cfg.BypassPrincipals = []string{"admin"}
				}
				want := previous(c.login, e)
				if got := Run("principals", c.login, typ, blob, e); got != want {
					t.Errorf("%+v daemon %s down %v: got %q, want %q", c, dn, down, got, want)
				}
			}
		}
	}
}

func TestObserveMisspeltPreviousKeyPrintsNothing(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	f := allow()
	e := observeEnv(f)
	e.UnknownKeys = []string{"previous_principals_files"}
	logb := logTo(&e)
	if got := Run("principals", "alice", typ, blob, e); got != "" {
		t.Fatalf("got %q", got)
	}
	if !strings.Contains(logb.String(), "previous rule unknown") {
		t.Errorf("log %q", logb.String())
	}
	if f.calls.Load() != 0 {
		t.Fatal("daemon contacted")
	}
}

// The certificate's key id goes with the observation, to name the
// person in the journal where no place matched.
func TestObserveSendsKeyID(t *testing.T) {
	user := newSigner(t)
	c := &ssh.Certificate{Key: user.PublicKey(), CertType: ssh.UserCert,
		KeyId: "alice@laptop", ValidPrincipals: []string{"alice"},
		ValidBefore: ssh.CertTimeInfinity}
	if err := c.SignCert(rand.Reader, newSigner(t)); err != nil {
		t.Fatal(err)
	}
	f := deny()
	f.req = make(chan daemon.Request, 1)
	Run("principals", "alice", c.Type(), b64(c), observeEnv(f))
	if r := <-f.req; r.KeyID != "alice@laptop" {
		t.Fatalf("request %+v", r)
	}
}

// The four pairings of an unversioned (0) and a versioned (1) check
// and daemon: the daemon side is tested in the daemon package. Here a
// daemon without a version or with this one admits as before, and one
// of an incompatible version refuses in enforce mode.
func TestEnforceDaemonVersions(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	for _, reply := range []string{
		`{"allow":true,"reason":"holder"}`,
		fmt.Sprintf(`{"allow":true,"reason":"holder","version":%d}`, daemon.ProtocolVersion),
	} {
		f := &fake{reply: reply + "\n", req: make(chan daemon.Request, 1)}
		if got := Run("principals", "alice", typ, blob, env(f)); got != "alice\n" {
			t.Errorf("%s: got %q", reply, got)
		}
		if r := <-f.req; r.Version != daemon.ProtocolVersion {
			t.Errorf("request version %d", r.Version)
		}
	}
	e := env(&fake{reply: `{"allow":true,"reason":"holder","version":2}` + "\n"})
	logb := logTo(&e)
	if got := Run("principals", "alice", typ, blob, e); got != "" {
		t.Fatalf("incompatible daemon: got %q", got)
	}
	want := fmt.Sprintf("daemon speaks protocol version 2, this program %d: restart the daemon", daemon.ProtocolVersion)
	if !strings.Contains(logb.String(), want) || !strings.Contains(logb.String(), "decision=deny") {
		t.Errorf("log %q lacks %q", logb.String(), want)
	}
}

func TestObserveDaemonVersions(t *testing.T) {
	typ, blob, _ := cert(t, "alice")
	for _, reply := range []string{
		`{"allow":false,"reason":"no","mode":"observe"}`,
		fmt.Sprintf(`{"allow":false,"reason":"no","mode":"observe","version":%d}`, daemon.ProtocolVersion),
	} {
		e := observeEnv(&fake{reply: reply + "\n"})
		logb := logTo(&e)
		if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
			t.Errorf("%s: got %q", reply, got)
		}
		if !strings.Contains(logb.String(), "decision=deny") {
			t.Errorf("%s: log %q", reply, logb.String())
		}
	}
	e := observeEnv(&fake{reply: `{"allow":true,"reason":"holder","mode":"observe","version":2}` + "\n"})
	logb := logTo(&e)
	if got := Run("principals", "alice", typ, blob, e); got != "alice\n" {
		t.Fatalf("incompatible daemon: got %q", got)
	}
	if !strings.Contains(logb.String(), "protocol version 2") || !strings.Contains(logb.String(), "decision=unknown") {
		t.Errorf("log %q", logb.String())
	}
}

// In enforce mode a keys query with nobody to judge is logged as no
// decision, not as a refusal: sshd sends one beside every certificate
// login, and for keys it accepts from authorized_keys files itself.
func TestEnforceKeysQueryWithoutPersonIsNoDecision(t *testing.T) {
	ctyp, cblob, _ := cert(t, "alice")
	ptyp, pblob, _, _ := plain(t)
	for _, q := range []struct {
		name, login string
		uid         int
		typ, blob   string
		why         string
	}{
		{"certificate", "labgrid", 1000, ctyp, cblob, "certificate in keys mode"},
		{"unknown plain key", "labgrid", 1000, ptyp, pblob, "no name for key"},
		{"unknown plain key for root", "root", 0, ptyp, pblob, "no name for key"},
	} {
		f := allow()
		e := env(f)
		e.UID = q.uid
		logb := logTo(&e)
		if got := Run("keys", q.login, q.typ, q.blob, e); got != "" {
			t.Errorf("%s: answered %q", q.name, got)
		}
		log := logb.String()
		if !strings.Contains(log, "decision=none") || strings.Contains(log, "decision=deny") ||
			!strings.Contains(log, `why="`+q.why+`"`) {
			t.Errorf("%s: log %q", q.name, log)
		}
		if f.calls.Load() != 0 {
			t.Errorf("%s: daemon asked", q.name)
		}
	}
}

// A plain key with a name is a person: refused, it is a denial.
func TestEnforceKeysQueryNamedKeyDenied(t *testing.T) {
	typ, blob, _, _ := plain(t)
	e := env(deny())
	e.Users = usersFor(t, "alice", typ, blob)
	logb := logTo(&e)
	if got := Run("keys", "alice", typ, blob, e); got != "" {
		t.Fatalf("got %q", got)
	}
	if !strings.Contains(logb.String(), "decision=deny") {
		t.Errorf("log %q", logb.String())
	}
}
