# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

VERSION ?= $(shell git describe --tags --match 'v[0-9]*' --abbrev=12 --always --dirty 2>/dev/null || echo dev)
# For the release: the deb version of a commit without a tag counts
# commits (a shallow clone counts wrong), and every file time is the
# commit's. The debs need DEB_MAINTAINER="Name <address>"; it has no
# default, so that nobody becomes Maintainer without choosing to.
COMMITS ?= $(shell git rev-list --count HEAD 2>/dev/null || echo 0)
SOURCE_DATE_EPOCH ?= $(shell git log -1 --format=%ct 2>/dev/null || echo 0)
DIST ?= dist
# A shallow clone lacks the tags behind its cut and the commit count:
# the targets that derive the version stop there instead of guessing,
# unless VERSION and COMMITS are both given.
ifneq ($(filter file,$(origin VERSION) $(origin COMMITS)),)
SHALLOW := $(shell git rev-parse --is-shallow-repository 2>/dev/null)
endif
define need-history
@test "$(SHALLOW)" != true || { echo 'make $@: a shallow clone gives a wrong version; run git fetch --unshallow --tags, or give VERSION and COMMITS' >&2; exit 1; }
endef
QEMU_ARM64 ?= qemu-aarch64
QEMU_ARM ?= qemu-arm

.PHONY: check build version release release-bin test-arm proto integration integration-systemd quickstart-readme

check:
	@test -z "$$(gofmt -l .)" || { gofmt -l .; exit 1; }
	go vet ./...
	go test -race ./...
	@sh examples/quickstart/walkthrough.sh --check-readme

# Writes the walk-through of examples/quickstart/README.md from
# walkthrough.sh, which runs exactly those commands.
quickstart-readme:
	sh examples/quickstart/walkthrough.sh --readme

build:
	CGO_ENABLED=0 go build -ldflags "-X main.version=$(VERSION)" -o bin/labgrid-bouncer ./cmd/labgrid-bouncer

# Static binaries for linux amd64, arm64 and armv7 and SHA256SUMS in
# $(DIST); release adds their debs (needs dpkg-deb and DEB_MAINTAINER).
# The values reach the script through the environment, so any
# character in them is passed as it is.
release release-bin version: export VERSION := $(VERSION)
release release-bin version: export COMMITS := $(COMMITS)
release release-bin: export SOURCE_DATE_EPOCH := $(SOURCE_DATE_EPOCH)
release release-bin: export DEB_MAINTAINER := $(DEB_MAINTAINER)
release release-bin: export DIST := $(DIST)
release:
	$(need-history)
	@test -n "$$DEB_MAINTAINER" || { echo 'make release: set DEB_MAINTAINER="Name <address>" for the debs, or run make release-bin for the binaries alone' >&2; exit 1; }
	sh packaging/release.sh "$$DIST"
release-bin:
	$(need-history)
	sh packaging/release.sh --no-deb "$$DIST"

# Prints VERSION (what the binary reports) and DEBVERSION (the debs').
version:
	$(need-history)
	@d=$$(sh packaging/deb/version.sh "$$VERSION" "$$COMMITS") && \
		printf 'VERSION=%s\nDEBVERSION=%s\n' "$$VERSION" "$$d"

# The unit tests of the arm64 and armv7 builds under user-mode
# emulation. Needs qemu-user (qemu-aarch64, qemu-arm) and the binfmt
# registration of qemu-user-binfmt: some tests run their own binary
# again. The release tests build on the host and are left out, and so
# are the tests whose check runs in a child of the test process, which
# qemu cannot run: it gives a process a made-up /proc/<own pid>/stat,
# so the daemon in the test process never sees its own start time as
# its child read it.
ARM_SKIP = ^(TestServeAnswersChildOfNamedProcess|TestServeListensBeforeHostKnown)$$
test-arm:
	CGO_ENABLED=0 GOARCH=arm64 go test -count=1 -p 1 -skip '$(ARM_SKIP)' -exec '$(QEMU_ARM64)' $$(go list ./... | grep -v /packaging)
	CGO_ENABLED=0 GOARCH=arm GOARM=7 go test -count=1 -p 1 -skip '$(ARM_SKIP)' -exec '$(QEMU_ARM)' $$(go list ./... | grep -v /packaging)

proto:
	buf generate

# Starts containers: run only inside a disposable virtual machine (see
# test/integration/README.md). GOFLAGS reaches the rig's own go build:
# the binary it tests honours LABGRID_BOUNCER_TEST_STOP only with the
# teststop tag.
integration:
	GOFLAGS=-tags=teststop go test -tags integration -count=1 -timeout 40m -v ./test/integration/

# Starts a PRIVILEGED container with systemd as init: run only inside a
# disposable virtual machine, never on a workstation (see
# test/integration/README.md).
integration-systemd:
	GOFLAGS=-tags=teststop go test -tags "integration systemd" -count=1 -timeout 60m -v -run TestSystemd ./test/integration/
