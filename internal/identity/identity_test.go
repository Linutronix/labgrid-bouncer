// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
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

func newCert(t *testing.T, certType uint32, principals ...string) (*ssh.Certificate, ssh.Signer) {
	t.Helper()
	ca, user := newSigner(t), newSigner(t)
	c := &ssh.Certificate{
		Key:             user.PublicKey(),
		CertType:        certType,
		ValidPrincipals: principals,
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return c, user
}

func b64(k ssh.PublicKey) string {
	return base64.StdEncoding.EncodeToString(k.Marshal())
}

func TestParsePlainKey(t *testing.T) {
	k := newSigner(t).PublicKey()
	got, err := Parse(k.Type(), b64(k))
	if err != nil {
		t.Fatal(err)
	}
	if got.IsCert || got.Principals != nil {
		t.Fatalf("plain key reported as cert: %+v", got)
	}
	if got.Fingerprint != ssh.FingerprintSHA256(k) {
		t.Fatalf("fingerprint = %q", got.Fingerprint)
	}
	if want := k.Type() + " " + b64(k); got.Line != want {
		t.Fatalf("line = %q, want %q", got.Line, want)
	}
	if got.Key == nil {
		t.Fatal("nil key")
	}
}

func TestParseCertificate(t *testing.T) {
	c, user := newCert(t, ssh.UserCert, "alice", "laptop/alice")
	got, err := Parse(c.Type(), b64(c))
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsCert {
		t.Fatal("IsCert false")
	}
	if len(got.Principals) != 2 || got.Principals[0] != "alice" ||
		got.Principals[1] != "laptop/alice" {
		t.Fatalf("principals = %v", got.Principals)
	}
	if got.Fingerprint != ssh.FingerprintSHA256(user.PublicKey()) {
		t.Fatalf("fingerprint = %q", got.Fingerprint)
	}
}

func TestParseHostCertificateRejected(t *testing.T) {
	c, _ := newCert(t, ssh.HostCert, "rack-01")
	got, err := Parse(c.Type(), b64(c))
	if err == nil {
		t.Fatal("host certificate accepted")
	}
	if got.Key != nil || got.Line != "" {
		t.Fatalf("non-zero Presented on error: %+v", got)
	}
}

func TestParseRejects(t *testing.T) {
	k := newSigner(t).PublicKey()
	cases := map[string][2]string{
		"empty":         {"", ""},
		"empty blob":    {k.Type(), ""},
		"not base64":    {k.Type(), "!!!not base64!!!"},
		"type mismatch": {"ssh-rsa", b64(k)},
		"garbage blob":  {k.Type(), base64.StdEncoding.EncodeToString([]byte("junk"))},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := Parse(c[0], c[1])
			if err == nil {
				t.Fatal("expected error")
			}
			if got.Key != nil || got.IsCert || got.Principals != nil ||
				got.Fingerprint != "" || got.Line != "" {
				t.Fatalf("non-zero Presented: %+v", got)
			}
		})
	}
}

func TestParseNeverPanics(t *testing.T) {
	c, _ := newCert(t, ssh.UserCert, "alice")
	blob := c.Marshal()
	for i := 0; i <= len(blob); i++ {
		_, _ = Parse(c.Type(), base64.StdEncoding.EncodeToString(blob[:i]))
	}
	for n := 0; n < 200; n++ {
		buf := make([]byte, n)
		_, _ = rand.Read(buf)
		_, _ = Parse(c.Type(), base64.StdEncoding.EncodeToString(buf))
		_, _ = Parse("ssh-ed25519", base64.StdEncoding.EncodeToString(buf))
	}
}

func usersLine(name string, k ssh.PublicKey) string {
	return name + " " + k.Type() + " " + b64(k) + "\n"
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "users")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUsersLookup(t *testing.T) {
	a, b := newSigner(t).PublicKey(), newSigner(t).PublicKey()
	p := writeFile(t, "# users\n\n"+usersLine("alice", a)+
		"bob "+b.Type()+" "+b64(b)+" bob@laptop\n")
	u, err := LoadUsers(p)
	if err != nil {
		t.Fatal(err)
	}
	if n, ok := u.Name(ssh.FingerprintSHA256(a)); !ok || n != "alice" {
		t.Fatalf("alice: %q %v", n, ok)
	}
	if n, ok := u.Name(ssh.FingerprintSHA256(b)); !ok || n != "bob" {
		t.Fatalf("bob: %q %v", n, ok)
	}
	if _, ok := u.Name("SHA256:nope"); ok {
		t.Fatal("unknown fingerprint found")
	}
	e, err := LoadUsers("")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := e.Name(ssh.FingerprintSHA256(a)); ok {
		t.Fatal("empty set matched")
	}
	if _, err := LoadUsers(filepath.Join(t.TempDir(), "missing")); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestUsersBadLine(t *testing.T) {
	a := newSigner(t).PublicKey()
	c, _ := newCert(t, ssh.UserCert, "alice")
	dup := newSigner(t).PublicKey()
	cases := map[string]struct{ content, want string }{
		"short":   {usersLine("alice", a) + "bob ssh-ed25519\n", "line 2"},
		"badkey":  {usersLine("alice", a) + "bob ssh-ed25519 AAAA\n", "line 2"},
		"cert":    {usersLine("alice", a) + "bob " + c.Type() + " " + b64(c) + "\n", "line 2"},
		"dup":     {usersLine("alice", dup) + "# c\n" + usersLine("bob", dup), "line 3"},
		"comment": {"# one\nonly two\n", "line 2"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := LoadUsers(writeFile(t, c.content))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want containing %q", err, c.want)
			}
		})
	}
}

func TestUsersReload(t *testing.T) {
	a, b := newSigner(t).PublicKey(), newSigner(t).PublicKey()
	p := writeFile(t, usersLine("alice", a))
	u, err := LoadUsers(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(usersLine("bob", b)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := u.Reload(); err != nil {
		t.Fatal(err)
	}
	if _, ok := u.Name(ssh.FingerprintSHA256(a)); ok {
		t.Fatal("old entry survived reload")
	}
	if n, ok := u.Name(ssh.FingerprintSHA256(b)); !ok || n != "bob" {
		t.Fatalf("bob: %q %v", n, ok)
	}
	if err := os.WriteFile(p, []byte("broken\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := u.Reload(); err == nil {
		t.Fatal("bad file accepted")
	}
	if n, ok := u.Name(ssh.FingerprintSHA256(b)); !ok || n != "bob" {
		t.Fatalf("previous content lost: %q %v", n, ok)
	}
}

func TestUsersConcurrent(t *testing.T) {
	a := newSigner(t).PublicKey()
	p := writeFile(t, usersLine("alice", a))
	u, err := LoadUsers(p)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			_ = u.Reload()
		}
	}()
	for i := 0; i < 200; i++ {
		u.Name(ssh.FingerprintSHA256(a))
	}
	<-done
}

func TestParseRejectsNoncanonicalInput(t *testing.T) {
	k := newSigner(t).PublicKey()
	good := b64(k)
	cases := map[string][2]string{
		"newline in blob":  {k.Type(), good[:8] + "\n" + good[8:]},
		"crlf in blob":     {k.Type(), good[:8] + "\r\n" + good[8:]},
		"trailing newline": {k.Type(), good + "\n"},
		"space in blob":    {k.Type(), good[:8] + " " + good[8:]},
		"trailing bytes": {k.Type(), base64.StdEncoding.EncodeToString(
			append(k.Marshal(), 'x', 'y'))},
		"type trailing space":   {k.Type() + " ", good},
		"type trailing newline": {k.Type() + "\n", good},
		"type control char":     {k.Type() + "\x01", good},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := Parse(c[0], c[1])
			if err == nil {
				t.Fatalf("accepted: %+v", got)
			}
			if got.Key != nil || got.Line != "" {
				t.Fatalf("non-zero Presented: %+v", got)
			}
		})
	}
}

func TestParseLineCanonical(t *testing.T) {
	k := newSigner(t).PublicKey()
	c, _ := newCert(t, ssh.UserCert, "alice")
	for _, key := range []ssh.PublicKey{k, c} {
		got, err := Parse(key.Type(), b64(key))
		if err != nil {
			t.Fatal(err)
		}
		if want := key.Type() + " " + b64(key); got.Line != want {
			t.Fatalf("line = %q, want %q", got.Line, want)
		}
		if strings.Count(got.Line, " ") != 1 || strings.ContainsAny(got.Line, "\r\n\t") {
			t.Fatalf("line has stray whitespace: %q", got.Line)
		}
	}
}

func TestParseCertificateNoPrincipals(t *testing.T) {
	c, _ := newCert(t, ssh.UserCert)
	got, err := Parse(c.Type(), b64(c))
	if err != nil {
		t.Fatal(err)
	}
	if !got.IsCert || len(got.Principals) != 0 {
		t.Fatalf("got %+v", got)
	}
}

// The key id names the certificate in the observe journal: it is kept
// printable and bounded, as the certificate authority may put anything
// there.
func TestParseCertificateKeyID(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"alice@laptop", "alice@laptop"},
		{"", ""},
		{"a\x01b\nc", "a?b?c"},
		{"alice" + string(rune(0x202e)) + "x", "alice?x"},
		{strings.Repeat("x", 300), strings.Repeat("x", maxKeyID)},
	} {
		c, _ := newCert(t, ssh.UserCert, "alice")
		c.KeyId = tc.in
		if err := c.SignCert(rand.Reader, newSigner(t)); err != nil {
			t.Fatal(err)
		}
		got, err := Parse(c.Type(), b64(c))
		if err != nil {
			t.Fatal(err)
		}
		if got.KeyID != tc.want {
			t.Errorf("key id %q: got %q, want %q", tc.in, got.KeyID, tc.want)
		}
	}
	k := newSigner(t).PublicKey()
	if got, _ := Parse(k.Type(), b64(k)); got.KeyID != "" {
		t.Errorf("plain key has key id %q", got.KeyID)
	}
}
