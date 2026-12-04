// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

package sshdconf

import "strings"

// Class says what a keyword set in a Match block can change.
type Class int

const (
	// Login: who can log in, or by which method and credentials.
	Login Class = iota
	// Access: what a login may do once in (forwarding, commands,
	// chroot, sessions).
	Access
	// Other: neither (logging, timeouts, deprecated and ignored
	// keywords, the structure of the files).
	Other
)

// matchKeywords classifies every keyword sshd accepts inside a Match
// block (servconf.c, SSHCFG_MATCH), named as sshd_config(5) spells
// them; testdata/servconf-keywords.txt is the table they come from,
// and a test keeps the two in step.
var matchKeywords = map[string]Class{
	"AllowUsers":                      Login,
	"DenyUsers":                       Login,
	"AllowGroups":                     Login,
	"DenyGroups":                      Login,
	"PermitRootLogin":                 Login,
	"PasswordAuthentication":          Login,
	"KbdInteractiveAuthentication":    Login,
	"ChallengeResponseAuthentication": Login,
	"SkeyAuthentication":              Login,
	"PermitEmptyPasswords":            Login,
	"PAMServiceName":                  Login,
	"PubkeyAuthentication":            Login,
	"PubkeyAcceptedAlgorithms":        Login,
	"PubkeyAcceptedKeyTypes":          Login,
	"PubkeyAuthOptions":               Login,
	"CASignatureAlgorithms":           Login,
	"RequiredRSASize":                 Login,
	"RevokedKeys":                     Login,
	"AuthenticationMethods":           Login,
	"AuthorizedKeysFile":              Login,
	"AuthorizedKeysCommand":           Login,
	"AuthorizedKeysCommandUser":       Login,
	"AuthorizedPrincipalsFile":        Login,
	"AuthorizedPrincipalsCommand":     Login,
	"AuthorizedPrincipalsCommandUser": Login,
	"TrustedUserCAKeys":               Login,
	"HostbasedAuthentication":         Login,
	"HostbasedAcceptedAlgorithms":     Login,
	"HostbasedAcceptedKeyTypes":       Login,
	"HostbasedUsesNameFromPacketOnly": Login,
	"IgnoreRhosts":                    Login,
	"GSSAPIAuthentication":            Login,
	"KerberosAuthentication":          Login,
	"MaxAuthTries":                    Login,
	"RefuseConnection":                Login,

	"AcceptEnv":                  Access,
	"AllowAgentForwarding":       Access,
	"AllowStreamLocalForwarding": Access,
	"AllowTcpForwarding":         Access,
	"ChrootDirectory":            Access,
	"DisableForwarding":          Access,
	"ForceCommand":               Access,
	"GatewayPorts":               Access,
	"MaxSessions":                Access,
	"PermitListen":               Access,
	"PermitOpen":                 Access,
	"PermitTTY":                  Access,
	"PermitTunnel":               Access,
	"PermitUserRC":               Access,
	"SetEnv":                     Access,
	"StreamLocalBindMask":        Access,
	"StreamLocalBindUnlink":      Access,
	"Subsystem":                  Access,
	"X11DisplayOffset":           Access,
	"X11Forwarding":              Access,
	"X11UseLocalhost":            Access,

	"Banner":                  Other,
	"ChannelTimeout":          Other,
	"ClientAliveCountMax":     Other,
	"ClientAliveInterval":     Other,
	"ExposeAuthInfo":          Other,
	"IPQoS":                   Other,
	"LogLevel":                Other,
	"LogVerbose":              Other,
	"RDomain":                 Other,
	"RekeyLimit":              Other,
	"UnusedConnectionTimeout": Other,
	// Deprecated: sshd logs them and ignores them.
	"AuthorizedKeysFile2":     Other,
	"RhostsRSAAuthentication": Other,
	"RSAAuthentication":       Other,
	// The reader resolves them.
	"Include": Other,
	"Match":   Other,
}

// byLower maps a keyword in lower case to its name in matchKeywords.
var byLower = func() map[string]string {
	m := map[string]string{}
	for k := range matchKeywords {
		m[strings.ToLower(k)] = k
	}
	return m
}()

// KeywordClass is the class of keyword kw (any case) in a Match
// block. A keyword not in sshd's table, as a patched or later sshd may
// know, may decide logins: it is Login.
func KeywordClass(kw string) Class {
	if n, ok := byLower[strings.ToLower(kw)]; ok {
		return matchKeywords[n]
	}
	return Login
}

// KeywordName is kw as sshd_config(5) spells it, when sshd's table
// has it in Match blocks; otherwise kw.
func KeywordName(kw string) string {
	if n, ok := byLower[strings.ToLower(kw)]; ok {
		return n
	}
	return kw
}

// aliases are keywords sshd -T prints under another name.
var aliases = map[string]string{
	"challengeresponseauthentication": "kbdinteractiveauthentication",
	"skeyauthentication":              "kbdinteractiveauthentication",
	"pubkeyacceptedkeytypes":          "pubkeyacceptedalgorithms",
	"hostbasedacceptedkeytypes":       "hostbasedacceptedalgorithms",
	"dsaauthentication":               "pubkeyauthentication",
}

// DumpKey is the name sshd -T prints keyword kw (lower case) under.
func DumpKey(kw string) string {
	if a, ok := aliases[kw]; ok {
		return a
	}
	return kw
}
