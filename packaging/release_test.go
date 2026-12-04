// SPDX-FileCopyrightText: 2026 Linutronix GmbH
//
// SPDX-License-Identifier: Apache-2.0

// Package packaging holds the tests of the release build: make
// release, the debs and their maintainer scripts.
package packaging

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/elf"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const (
	testVersion = "v1.2.3-4-gabc1234"
	testDebVer  = "1.2.3+git4.abc1234-1"
	testEpoch   = 1700000000
	testMaint   = "labgrid-bouncer maintainers <maintainers@example.invalid>"
)

// arches are the release targets: file name suffix, ELF class and
// machine, GOARCH, GOARM and the deb architecture.
var arches = []struct {
	name    string
	class   elf.Class
	machine elf.Machine
	goarch  string
	goarm   string
	deb     string
}{
	{"amd64", elf.ELFCLASS64, elf.EM_X86_64, "amd64", "", "amd64"},
	{"arm64", elf.ELFCLASS64, elf.EM_AARCH64, "arm64", "", "arm64"},
	{"armv7", elf.ELFCLASS32, elf.EM_ARM, "arm", "7", "armhf"},
}

func binName(arch string) string { return "labgrid-bouncer_1.2.3-4-gabc1234_linux_" + arch }
func debName(arch string) string { return "labgrid-bouncer_" + testDebVer + "_" + arch + ".deb" }

// licName is the file with the licence texts, for the binaries that
// are downloaded on their own.
const licName = "labgrid-bouncer_1.2.3-4-gabc1234_LICENSES.txt"

func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

func needTools(t *testing.T) {
	t.Helper()
	for _, tool := range []string{"make", "dpkg-deb", "sha256sum", "gzip"} {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("the release build needs %s", tool)
		}
	}
}

// makeRelease runs "make release" in src into dist with the test's
// version inputs; env is added to the environment.
func makeRelease(src, dist string, env ...string) error {
	out, err := makeTarget(src, "release", dist, "DEB_MAINTAINER="+testMaint, env...)
	if err != nil {
		return fmt.Errorf("make release in %s: %v\n%s", src, err, out)
	}
	return nil
}

// makeTarget runs make target in src with the test's version inputs
// and extra (a make variable or ""), without DEB_MAINTAINER in the
// environment.
func makeTarget(src, target, dist, extra string, env ...string) (string, error) {
	args := []string{"-s", "-C", src, target, "VERSION=" + testVersion, "COMMITS=57",
		fmt.Sprintf("SOURCE_DATE_EPOCH=%d", testEpoch), "DIST=" + dist}
	if extra != "" {
		args = append(args, extra)
	}
	cmd := exec.Command("make", args...)
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "DEB_MAINTAINER=") {
			cmd.Env = append(cmd.Env, e)
		}
	}
	cmd.Env = append(cmd.Env, env...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// TestReleaseNeedsMaintainer: without DEB_MAINTAINER make release
// stops at once and names make release-bin, which builds the binaries
// and their sums alone.
func TestReleaseNeedsMaintainer(t *testing.T) {
	needTools(t)
	dist := t.TempDir()
	out, err := makeTarget(repoRoot(t), "release", dist, "")
	if err == nil || !strings.Contains(out, "set DEB_MAINTAINER") || !strings.Contains(out, "make release-bin") {
		t.Fatalf("make release without DEB_MAINTAINER: %v\n%s", err, out)
	}
	if ents, _ := os.ReadDir(dist); len(ents) != 0 {
		t.Errorf("make release without DEB_MAINTAINER wrote %d files", len(ents))
	}
	if out, err := makeTarget(repoRoot(t), "release-bin", dist, ""); err != nil {
		t.Fatalf("make release-bin: %v\n%s", err, out)
	}
	var want []string
	for _, a := range arches {
		want = append(want, binName(a.name))
	}
	want = append(want, licName, "SHA256SUMS")
	sort.Strings(want)
	var got []string
	ents, _ := os.ReadDir(dist)
	for _, e := range ents {
		got = append(got, e.Name())
	}
	if !slices.Equal(got, want) {
		t.Errorf("make release-bin wrote %q, want %q", got, want)
	}
	full := first(t)
	for _, n := range want {
		a, _ := os.ReadFile(filepath.Join(dist, n))
		b, _ := os.ReadFile(filepath.Join(full, n))
		if n != "SHA256SUMS" && !bytes.Equal(a, b) {
			t.Errorf("%s from make release-bin differs from make release's", n)
		}
	}
}

// TestDebMaintainerValue: the maintainer reaches the control file as
// given, whatever characters it has; a value that is not one line
// "Name <address>" is refused.
func TestDebMaintainerValue(t *testing.T) {
	needTools(t)
	bin := filepath.Join(first(t), binName("amd64"))
	build := func(maint string) (string, string, error) {
		out := t.TempDir()
		cmd := exec.Command("sh", "deb/build.sh", bin, "amd64", "1.0-1", out)
		cmd.Env = append(os.Environ(), fmt.Sprintf("SOURCE_DATE_EPOCH=%d", testEpoch), "DEB_MAINTAINER="+maint)
		b, err := cmd.CombinedOutput()
		return out, string(b), err
	}
	odd := `the bouncer's maintainers & co | a\b <maintainers@example.invalid>`
	out, msg, err := build(odd)
	if err != nil {
		t.Fatalf("build.sh: %v\n%s", err, msg)
	}
	got, err := exec.Command("dpkg-deb", "-f", filepath.Join(out, "labgrid-bouncer_1.0-1_amd64.deb"), "Maintainer").Output()
	if err != nil || strings.TrimSpace(string(got)) != odd {
		t.Errorf("Maintainer %q (%v), want %q", got, err, odd)
	}
	for _, bad := range []string{"no address", "x <a@b>\nDepends: evil", "<a@b>"} {
		if _, msg, err := build(bad); err == nil || !strings.Contains(msg, "must be one line") {
			t.Errorf("build.sh with maintainer %q: %v\n%s", bad, err, msg)
		}
	}
}

var (
	firstOnce sync.Once
	firstDir  string
	firstErr  error
)

// first is the release built once from the repository for all tests.
func first(t *testing.T) string {
	t.Helper()
	needTools(t)
	firstOnce.Do(func() {
		firstDir, firstErr = os.MkdirTemp("", "lb-release-")
		if firstErr == nil {
			firstErr = makeRelease(repoRoot(t), firstDir)
		}
	})
	if firstErr != nil {
		t.Fatal(firstErr)
	}
	return firstDir
}

func TestMain(m *testing.M) {
	code := m.Run()
	if firstDir != "" {
		os.RemoveAll(firstDir)
	}
	os.Exit(code)
}

func TestReleaseFiles(t *testing.T) {
	dist := first(t)
	var want []string
	for _, a := range arches {
		want = append(want, binName(a.name), debName(a.deb))
	}
	want = append(want, licName, "SHA256SUMS")
	sort.Strings(want)
	ents, err := os.ReadDir(dist)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range ents {
		got = append(got, e.Name())
	}
	if !slices.Equal(got, want) {
		t.Fatalf("files in dist:\n%q\nwant\n%q", got, want)
	}
	sums, err := os.ReadFile(filepath.Join(dist, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for _, n := range want {
		if n == "SHA256SUMS" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dist, n))
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(data)
		lines = append(lines, hex.EncodeToString(sum[:])+"  "+n)
	}
	sort.Slice(lines, func(i, j int) bool { return lines[i][66:] < lines[j][66:] })
	if string(sums) != strings.Join(lines, "\n")+"\n" {
		t.Errorf("SHA256SUMS:\n%s\nwant\n%s", sums, strings.Join(lines, "\n"))
	}
}

// TestReleaseLicences: the licence file names the labgrid protocol
// file and carries NOTICE and both licence texts as the tree has them.
func TestReleaseLicences(t *testing.T) {
	dist := first(t)
	got, err := os.ReadFile(filepath.Join(dist, licName))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "internal/pb") || !strings.Contains(string(got), "LGPL-2.1-or-later") {
		t.Errorf("the licence file does not name the LGPL part:\n%.400s", got)
	}
	notice, err := os.ReadFile(filepath.Join(repoRoot(t), "NOTICE"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(got, notice) {
		t.Error("the licence file lacks the text of NOTICE")
	}
	for _, n := range []string{"Apache-2.0.txt", "LGPL-2.1-or-later.txt"} {
		text, err := os.ReadFile(filepath.Join(repoRoot(t), "LICENSES", n))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Contains(got, text) {
			t.Errorf("the licence file lacks the text of LICENSES/%s", n)
		}
	}
}

// TestReleaseReproducible builds again from a copy of the tree at
// another path, with another umask, time zone and locale and with
// GOFLAGS asking for the teststop tag: every file must be identical.
func TestReleaseReproducible(t *testing.T) {
	dist := first(t)
	src := filepath.Join(t.TempDir(), "elsewhere", "labgrid-bouncer")
	copyTree(t, repoRoot(t), src)
	second := t.TempDir()
	old := syscall.Umask(0o077)
	err := makeRelease(src, second, "GOFLAGS=-tags=teststop", "TZ=Pacific/Auckland", "LC_ALL=C.UTF-8")
	syscall.Umask(old)
	if err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(dist)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		a, err := os.ReadFile(filepath.Join(dist, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(filepath.Join(second, e.Name()))
		if err != nil {
			t.Errorf("second build: %v", err)
			continue
		}
		if !bytes.Equal(a, b) {
			t.Errorf("%s differs between two builds of the same tree", e.Name())
		}
	}
}

// copyTree copies the regular files and directories of the
// repository, without build output and without directories whose
// name starts with a dot (version control, CI, local workspaces): the
// build needs none of them.
func copyTree(t *testing.T, from, to string) {
	t.Helper()
	output := map[string]bool{"dist": true, "bin": true}
	err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, p)
		if d.IsDir() && rel != "." && (output[rel] || strings.HasPrefix(d.Name(), ".")) {
			return filepath.SkipDir
		}
		dst := filepath.Join(to, rel)
		switch {
		case d.IsDir():
			return os.MkdirAll(dst, 0o755)
		case d.Type().IsRegular():
			data, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			return os.WriteFile(dst, data, fi.Mode().Perm())
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestReleaseBinaries reads each binary's ELF header and build
// information: static, stripped, the right machine, no build tags.
func TestReleaseBinaries(t *testing.T) {
	dist := first(t)
	for _, a := range arches {
		t.Run(a.name, func(t *testing.T) {
			p := filepath.Join(dist, binName(a.name))
			f, err := elf.Open(p)
			if err != nil {
				t.Fatal(err)
			}
			defer f.Close()
			if f.Class != a.class || f.Machine != a.machine || f.Type != elf.ET_EXEC {
				t.Errorf("ELF %v %v %v, want %v %v ET_EXEC", f.Class, f.Machine, f.Type, a.class, a.machine)
			}
			for _, prog := range f.Progs {
				if prog.Type == elf.PT_INTERP || prog.Type == elf.PT_DYNAMIC {
					t.Errorf("program header %v: not a static binary", prog.Type)
				}
			}
			if libs, _ := f.ImportedLibraries(); len(libs) > 0 {
				t.Errorf("needs shared libraries %v", libs)
			}
			if f.Section(".symtab") != nil {
				t.Error("not stripped: .symtab present")
			}
			bi, err := buildinfo.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			set := map[string]string{}
			for _, s := range bi.Settings {
				set[s.Key] = s.Value
			}
			want := map[string]string{"GOOS": "linux", "GOARCH": a.goarch, "CGO_ENABLED": "0", "-trimpath": "true"}
			if a.goarm != "" {
				want["GOARM"] = a.goarm
			}
			for k, v := range want {
				if set[k] != v {
					t.Errorf("build setting %s = %q, want %q", k, set[k], v)
				}
			}
			if tags, ok := set["-tags"]; ok {
				t.Errorf("built with tags %q", tags)
			}
			data, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(data, []byte(testVersion)) {
				t.Errorf("the version %s is not in the binary", testVersion)
			}
		})
	}
}

// debEntry is one member of a deb's data archive.
type debEntry struct {
	name string
	mode int64
	typ  byte
	data []byte
}

func debData(t *testing.T, deb string) []debEntry {
	t.Helper()
	out, err := exec.Command("dpkg-deb", "--fsys-tarfile", deb).Output()
	if err != nil {
		t.Fatalf("dpkg-deb --fsys-tarfile %s: %v", deb, err)
	}
	var ents []debEntry
	tr := tar.NewReader(bytes.NewReader(out))
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Uid != 0 || h.Gid != 0 || h.Uname != "root" || h.Gname != "root" {
			t.Errorf("%s: owner %d/%d %s/%s, want root", h.Name, h.Uid, h.Gid, h.Uname, h.Gname)
		}
		if !h.ModTime.Equal(time.Unix(testEpoch, 0)) {
			t.Errorf("%s: time %v, want %v", h.Name, h.ModTime.UTC(), time.Unix(testEpoch, 0).UTC())
		}
		data, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		ents = append(ents, debEntry{h.Name, h.Mode, h.Typeflag, data})
	}
	return ents
}

func TestDebs(t *testing.T) {
	dist := first(t)
	root := repoRoot(t)
	wantFiles := []string{
		"./", "./usr/", "./usr/bin/", "./usr/bin/labgrid-bouncer",
		"./usr/share/", "./usr/share/doc/", "./usr/share/doc/labgrid-bouncer/",
		"./usr/share/doc/labgrid-bouncer/README.md.gz",
		"./usr/share/doc/labgrid-bouncer/SECURITY.md.gz",
		"./usr/share/doc/labgrid-bouncer/changelog.Debian.gz",
		"./usr/share/doc/labgrid-bouncer/changelog.gz",
		"./usr/share/doc/labgrid-bouncer/copyright",
		"./usr/share/doc/labgrid-bouncer/docs/",
	}
	// Every page of docs/ but the maintainers' release notes, under
	// its own name.
	pages := map[string]string{}
	srcs, err := filepath.Glob(filepath.Join(root, "docs", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range srcs {
		base := filepath.Base(src)
		if base == "releasing.md" {
			continue
		}
		name := "./usr/share/doc/labgrid-bouncer/docs/" + base + ".gz"
		pages[name] = src
		wantFiles = append(wantFiles, name)
	}
	for _, p := range []string{"install.md", "operate.md", "limits.md", "reference.md", "special-hosts.md"} {
		if _, ok := pages["./usr/share/doc/labgrid-bouncer/docs/"+p+".gz"]; !ok {
			t.Fatalf("docs/%s is missing", p)
		}
	}
	wantFiles = append(wantFiles,
		"./usr/share/lintian/", "./usr/share/lintian/overrides/",
		"./usr/share/lintian/overrides/labgrid-bouncer")
	for _, a := range arches {
		t.Run(a.deb, func(t *testing.T) {
			deb := filepath.Join(dist, debName(a.deb))
			for field, want := range map[string]string{
				"Package": "labgrid-bouncer", "Version": testDebVer,
				"Architecture": a.deb, "Maintainer": testMaint,
			} {
				out, err := exec.Command("dpkg-deb", "-f", deb, field).Output()
				if err != nil || strings.TrimSpace(string(out)) != want {
					t.Errorf("%s: %q (%v), want %q", field, out, err, want)
				}
			}
			ents := debData(t, deb)
			var names []string
			for _, e := range ents {
				names = append(names, e.name)
				want := int64(0o644)
				switch {
				case e.typ == tar.TypeDir, e.name == "./usr/bin/labgrid-bouncer":
					want = 0o755
				}
				if e.mode != want {
					t.Errorf("%s: mode %o, want %o", e.name, e.mode, want)
				}
				if src, ok := pages[e.name]; ok {
					zr, err := gzip.NewReader(bytes.NewReader(e.data))
					if err != nil {
						t.Fatalf("%s: %v", e.name, err)
					}
					got, err := io.ReadAll(zr)
					if err != nil {
						t.Fatalf("%s: %v", e.name, err)
					}
					page, err := os.ReadFile(src)
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(got, page) {
						t.Errorf("%s is not %s", e.name, src)
					}
				}
				if e.name == "./usr/bin/labgrid-bouncer" {
					bin, err := os.ReadFile(filepath.Join(dist, binName(a.name)))
					if err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(e.data, bin) {
						t.Errorf("the deb's binary is not %s", binName(a.name))
					}
				}
			}
			if !slices.Equal(names, wantFiles) {
				t.Errorf("deb contents:\n%q\nwant\n%q", names, wantFiles)
			}

			ctl := t.TempDir()
			if out, err := exec.Command("dpkg-deb", "-e", deb, ctl).CombinedOutput(); err != nil {
				t.Fatalf("dpkg-deb -e: %v\n%s", err, out)
			}
			for _, s := range []string{"postinst", "prerm", "postrm"} {
				got, err := os.ReadFile(filepath.Join(ctl, s))
				if err != nil {
					t.Fatal(err)
				}
				src, err := os.ReadFile(filepath.Join(root, "packaging", "deb", s))
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got, src) {
					t.Errorf("%s in the deb is not packaging/deb/%s", s, s)
				}
				if fi, err := os.Stat(filepath.Join(ctl, s)); err != nil || fi.Mode().Perm() != 0o755 {
					t.Errorf("%s: mode %v (%v), want 0755", s, fi.Mode(), err)
				}
			}
			sums, err := os.ReadFile(filepath.Join(ctl, "md5sums"))
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			for _, e := range ents {
				if e.typ == tar.TypeReg {
					sum := md5.Sum(e.data)
					want = append(want, hex.EncodeToString(sum[:])+"  "+strings.TrimPrefix(e.name, "./"))
				}
			}
			if string(sums) != strings.Join(want, "\n")+"\n" {
				t.Errorf("md5sums:\n%s\nwant\n%s", sums, strings.Join(want, "\n"))
			}
		})
	}
}

func debVersion(t *testing.T, describe, commits string) string {
	t.Helper()
	out, err := exec.Command("sh", "deb/version.sh", describe, commits).Output()
	if err != nil {
		t.Fatalf("version.sh %q %q: %v", describe, commits, err)
	}
	return strings.TrimSpace(string(out))
}

// debVersionSyntax is deb-version(7) for a version with a revision
// and without an epoch.
var debVersionSyntax = regexp.MustCompile(`^[0-9][A-Za-z0-9.+~-]*-[A-Za-z0-9.+~]+$`)

func TestDebVersion(t *testing.T) {
	for _, c := range []struct{ describe, commits, want string }{
		{"v1.2.3", "9", "1.2.3-1"},
		{"1.2.3", "9", "1.2.3-1"},
		{"v1.2.3-rc1", "9", "1.2.3~rc1-1"},
		{"v1.2.3-4-gabc1234", "9", "1.2.3+git4.abc1234-1"},
		{"v1.2.3-rc1-2-gabc1234", "9", "1.2.3~rc1+git2.abc1234-1"},
		{"v1.2.3-rc.1", "9", "1.2.3~rc.1-1"},
		{"v1.2.3-rc.1-2-gabc1234", "9", "1.2.3~rc.1+git2.abc1234-1"},
		{"v1.2.3-4-gabc1234-dirty", "9", "1.2.3+git4.abc1234+dirty-1"},
		{"abc1234", "57", "0~git57.abc1234-1"},
		{"v1.2.3-4-gabc1234def56", "9", "1.2.3+git4.abc1234def56-1"},
		{"abc1234def56", "57", "0~git57.abc1234def56-1"},
		{"1234567", "57", "0~git57.1234567-1"},
		{"abc1234-dirty", "57", "0~git57.abc1234+dirty-1"},
		{"abc1234", "", "0~git0.abc1234-1"},
		{"dev", "0", "0~dev-1"},
		{"", "0", "0~dev-1"},
		{"some-branch-name", "3", "0~dev-1"},
	} {
		got := debVersion(t, c.describe, c.commits)
		if got != c.want {
			t.Errorf("version.sh %q %q = %q, want %q", c.describe, c.commits, got, c.want)
		}
		if !debVersionSyntax.MatchString(got) {
			t.Errorf("%q is not a valid dpkg version", got)
		}
	}
	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg --compare-versions is not available")
	}
	order := []string{
		debVersion(t, "dev", "0"),
		debVersion(t, "abc1234", "56"),
		debVersion(t, "0123def", "57"),
		debVersion(t, "v1.2.3-rc1", "60"),
		debVersion(t, "v1.2.3-rc1-2-gabc1234", "62"),
		debVersion(t, "v1.2.3-rc.1", "63"),
		debVersion(t, "v1.2.3-rc.1-2-gabc1234", "65"),
		debVersion(t, "v1.2.3-rc.2", "66"),
		debVersion(t, "v1.2.3", "70"),
		debVersion(t, "v1.2.3-4-gabc1234", "74"),
		debVersion(t, "v1.2.3-10-gabc1234", "80"),
		debVersion(t, "v1.2.4-rc1", "90"),
		debVersion(t, "v1.2.4", "95"),
	}
	for i := 1; i < len(order); i++ {
		if err := exec.Command("dpkg", "--compare-versions", order[i-1], "lt", order[i]).Run(); err != nil {
			t.Errorf("dpkg does not sort %s before %s", order[i-1], order[i])
		}
	}
}

// TestScriptsParse runs the shell's syntax check on every script and
// shellcheck when it is installed.
func TestScriptsParse(t *testing.T) {
	scripts := []string{"release.sh", "deb/build.sh", "deb/version.sh", "deb/postinst", "deb/prerm", "deb/postrm"}
	for _, s := range scripts {
		if out, err := exec.Command("sh", "-n", s).CombinedOutput(); err != nil {
			t.Errorf("sh -n %s: %v\n%s", s, err, out)
		}
	}
	if _, err := exec.LookPath("shellcheck"); err != nil {
		t.Skip("shellcheck is not installed")
	}
	if out, err := exec.Command("shellcheck", append([]string{"-s", "sh"}, scripts...)...).CombinedOutput(); err != nil {
		t.Errorf("shellcheck: %v\n%s", err, out)
	}
}

// gitRepo is a repository in a temporary directory with the files
// that derive the version, and a git that ignores the user's and the
// system's configuration.
type gitRepo struct {
	t   *testing.T
	dir string
	env []string
}

func newGitRepo(t *testing.T) *gitRepo {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	r := &gitRepo{t: t, dir: t.TempDir()}
	// make takes its variables from the environment too: a VERSION
	// set by the caller would replace the one git gives.
	for _, e := range os.Environ() {
		name, _, _ := strings.Cut(e, "=")
		if !slices.Contains([]string{"VERSION", "COMMITS", "SOURCE_DATE_EPOCH", "DIST", "MAKEFLAGS"}, name) {
			r.env = append(r.env, e)
		}
	}
	r.env = append(r.env, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1",
		"GIT_AUTHOR_NAME=alice", "GIT_AUTHOR_EMAIL=alice@example.invalid",
		"GIT_COMMITTER_NAME=alice", "GIT_COMMITTER_EMAIL=alice@example.invalid")
	root := repoRoot(t)
	for _, f := range []string{"Makefile", "packaging/release.sh", "packaging/deb/version.sh"} {
		data, err := os.ReadFile(filepath.Join(root, f))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(filepath.Join(r.dir, f)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.dir, f), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r.git("init", "-q", "-b", "main")
	r.git("add", ".")
	r.commit()
	return r
}

func (r *gitRepo) git(args ...string) string {
	r.t.Helper()
	cmd := exec.Command("git", append([]string{"-C", r.dir}, args...)...)
	cmd.Env = r.env
	out, err := cmd.CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %q: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (r *gitRepo) commit() { r.git("commit", "-q", "--allow-empty", "-m", "change") }

// version runs "make version" in dir and returns VERSION and
// DEBVERSION, or the output and the error.
func (r *gitRepo) version(dir string) (string, string, string, error) {
	cmd := exec.Command("make", "-s", "-C", dir, "version")
	cmd.Env = r.env
	b, err := cmd.CombinedOutput()
	out := string(b)
	m := regexp.MustCompile(`(?m)^VERSION=(.*)\nDEBVERSION=(.*)\n\z`).FindStringSubmatch(out)
	if err != nil || m == nil {
		return "", "", out, fmt.Errorf("make version: %v", err)
	}
	return m[1], m[2], out, nil
}

// TestVersionFromGit derives the versions from real tags: a release
// tag, a pre-release tag in the form the release uses, commits after
// each and a history without tags. dpkg must sort the debs in the
// order the commits were made, with the release after its
// pre-releases.
func TestVersionFromGit(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	r := newGitRepo(t)
	r.commit()
	short := func() string { return r.git("rev-parse", "--short=12", "HEAD") }
	type step struct{ version, deb string }
	var steps []step
	check := func(wantVer, wantDeb string) {
		t.Helper()
		v, d, out, err := r.version(r.dir)
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		if v != wantVer || d != wantDeb {
			t.Errorf("make version = %q %q, want %q %q", v, d, wantVer, wantDeb)
		}
		steps = append(steps, step{v, d})
	}

	check(short(), "0~git2."+short()+"-1")
	r.git("tag", "-a", "-m", "v0.1.0-rc.1", "v0.1.0-rc.1")
	check("v0.1.0-rc.1", "0.1.0~rc.1-1")
	r.commit()
	check("v0.1.0-rc.1-1-g"+short(), "0.1.0~rc.1+git1."+short()+"-1")
	r.git("tag", "v0.1.0-rc.2")
	check("v0.1.0-rc.2", "0.1.0~rc.2-1")
	r.commit()
	r.git("tag", "-a", "-m", "v0.1.0", "v0.1.0")
	check("v0.1.0", "0.1.0-1")
	r.commit()
	r.commit()
	check("v0.1.0-2-g"+short(), "0.1.0+git2."+short()+"-1")

	if _, err := exec.LookPath("dpkg"); err != nil {
		t.Skip("dpkg --compare-versions is not available")
	}
	for i := 1; i < len(steps); i++ {
		a, b := steps[i-1].deb, steps[i].deb
		if err := exec.Command("dpkg", "--compare-versions", a, "lt", b).Run(); err != nil {
			t.Errorf("dpkg does not sort %s before %s", a, b)
		}
	}
}

// TestVersionShallowClone: a shallow clone has neither the tags
// behind its cut nor the commit count, so the version targets and the
// release builds refuse to run in it instead of giving a wrong
// version.
func TestVersionShallowClone(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	r := newGitRepo(t)
	r.git("tag", "-a", "-m", "v0.1.0", "v0.1.0")
	r.commit()
	r.commit()
	shallow := filepath.Join(t.TempDir(), "shallow")
	r.git("clone", "-q", "--depth", "1", "file://"+r.dir, shallow)
	if _, _, out, err := r.version(shallow); err == nil || !strings.Contains(out, "shallow clone") {
		t.Errorf("make version in a shallow clone: %v\n%s", err, out)
	}
	for _, target := range []string{"release", "release-bin"} {
		dist := t.TempDir()
		cmd := exec.Command("make", "-s", "-C", shallow, target, "DIST="+dist, "DEB_MAINTAINER="+testMaint)
		cmd.Env = r.env
		out, err := cmd.CombinedOutput()
		if err == nil || !strings.Contains(string(out), "shallow clone") || !strings.Contains(string(out), "git fetch --unshallow") {
			t.Errorf("make %s in a shallow clone: %v\n%s", target, err, out)
		}
		if ents, _ := os.ReadDir(dist); len(ents) != 0 {
			t.Errorf("make %s in a shallow clone wrote %d files", target, len(ents))
		}
	}
	// Given both values, nothing is guessed and nothing is refused;
	// given one, the other would be guessed.
	cmd := exec.Command("make", "-s", "-C", shallow, "version", "VERSION=v0.1.0", "COMMITS=3")
	cmd.Env = r.env
	if out, err := cmd.CombinedOutput(); err != nil || string(out) != "VERSION=v0.1.0\nDEBVERSION=0.1.0-1\n" {
		t.Errorf("make version with VERSION and COMMITS in a shallow clone: %v\n%s", err, out)
	}
	for _, given := range []string{"VERSION=v0.1.0", "COMMITS=3"} {
		cmd := exec.Command("make", "-s", "-C", shallow, "version", given)
		cmd.Env = r.env
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "shallow clone") {
			t.Errorf("make version %s in a shallow clone: %v\n%s", given, err, out)
		}
	}
	// The full history gives the version again.
	r.git("-C", shallow, "fetch", "-q", "--unshallow", "--tags")
	v, d, out, err := r.version(shallow)
	if err != nil || !strings.HasPrefix(v, "v0.1.0-2-g") || !strings.HasPrefix(d, "0.1.0+git2.") {
		t.Errorf("make version after unshallow = %q %q (%v)\n%s", v, d, err, out)
	}
}

// TestDebFileName: GitHub stores a release file with "~" in its name
// under another name, so the file name of a pre-release deb has "-"
// there; the package's own version keeps the "~" that makes dpkg sort
// it before the release.
func TestDebFileName(t *testing.T) {
	needTools(t)
	bin := filepath.Join(first(t), binName("amd64"))
	out := t.TempDir()
	cmd := exec.Command("sh", "deb/build.sh", bin, "amd64", "0.1.0~rc.1-1", out)
	cmd.Env = append(os.Environ(), fmt.Sprintf("SOURCE_DATE_EPOCH=%d", testEpoch), "DEB_MAINTAINER="+testMaint)
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build.sh: %v\n%s", err, msg)
	}
	ents, _ := os.ReadDir(out)
	if len(ents) != 1 || ents[0].Name() != "labgrid-bouncer_0.1.0-rc.1-1_amd64.deb" {
		t.Fatalf("build.sh wrote %v, want labgrid-bouncer_0.1.0-rc.1-1_amd64.deb", ents)
	}
	got, err := exec.Command("dpkg-deb", "-f", filepath.Join(out, ents[0].Name()), "Version").Output()
	if err != nil || strings.TrimSpace(string(got)) != "0.1.0~rc.1-1" {
		t.Errorf("Version %q (%v), want 0.1.0~rc.1-1", got, err)
	}
}
