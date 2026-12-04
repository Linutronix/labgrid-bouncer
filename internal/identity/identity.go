// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package identity turns the key or certificate sshd hands the check
// command into principals or a key fingerprint.
package identity

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/Linutronix/labgrid-bouncer/internal/termtext"
)

// Presented is what a login offered.
type Presented struct {
	Key         ssh.PublicKey
	IsCert      bool
	Principals  []string // certificate principals, nil for a plain key
	Fingerprint string   // SHA256 of the plain key or the cert's key
	Line        string   // canonical "<type> <base64>" of the parsed key
	// KeyID is the certificate's key id, "" for a plain key, made safe
	// by termtext.Line and cut at maxKeyID bytes.
	KeyID string
}

// maxKeyID bounds the key id kept: it only names the certificate.
const maxKeyID = 128

// printableKeyID makes id safe to print on one line.
func printableKeyID(id string) string {
	id = termtext.Line(id)
	for len(id) > maxKeyID {
		_, n := utf8.DecodeLastRuneInString(id)
		id = id[:len(id)-n]
	}
	return id
}

// Parse decodes the sshd %t and %k tokens. It does not verify the
// certificate's signature or validity; sshd does that before it
// trusts the check's answer.
func Parse(keyType, b64 string) (Presented, error) {
	if keyType == "" || b64 == "" {
		return Presented{}, errors.New("identity: empty key type or blob")
	}
	if hasSpaceOrControl(keyType) || hasSpaceOrControl(b64) {
		return Presented{}, errors.New("identity: whitespace or control character in input")
	}
	blob, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return Presented{}, fmt.Errorf("identity: bad base64: %w", err)
	}
	key, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return Presented{}, fmt.Errorf("identity: bad key: %w", err)
	}
	if key.Type() != keyType {
		return Presented{}, fmt.Errorf("identity: key type %q does not match blob type %q",
			keyType, key.Type())
	}
	if !bytes.Equal(key.Marshal(), blob) {
		return Presented{}, errors.New("identity: trailing bytes after key")
	}
	line := key.Type() + " " + base64.StdEncoding.EncodeToString(key.Marshal())
	p := Presented{Key: key, Line: line}
	if cert, ok := key.(*ssh.Certificate); ok {
		if cert.CertType != ssh.UserCert {
			return Presented{}, errors.New("identity: not a user certificate")
		}
		p.IsCert = true
		p.Principals = append([]string{}, cert.ValidPrincipals...)
		p.Fingerprint = ssh.FingerprintSHA256(cert.Key)
		p.KeyID = printableKeyID(cert.KeyId)
		return p, nil
	}
	p.Fingerprint = ssh.FingerprintSHA256(key)
	return p, nil
}

func hasSpaceOrControl(s string) bool {
	for _, r := range s {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			return true
		}
	}
	return false
}
