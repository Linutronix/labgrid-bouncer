#!/bin/sh

# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# Writes the release into DIR: release.sh [--no-deb] DIR
# Environment: VERSION (git describe), COMMITS (commits up to HEAD),
# SOURCE_DATE_EPOCH (commit time), and DEB_MAINTAINER for the debs.
# Nothing else of the machine or the checkout reaches the artefacts:
# two builds of one commit with one Go toolchain and one dpkg-deb are
# identical.
set -eu
debs=true
if [ "${1:-}" = --no-deb ]; then
	debs=false
	shift
fi
dist=$1
: "${VERSION:?}" "${SOURCE_DATE_EPOCH:?}"
if $debs && [ -z "${DEB_MAINTAINER:-}" ]; then
	echo 'release.sh: set DEB_MAINTAINER="Name <address>" for the debs' >&2
	exit 1
fi
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/.." && pwd)
debver=$(sh "$here/deb/version.sh" "$VERSION" "${COMMITS:-0}")
filever=${VERSION#v}

mkdir -p "$dist"
rm -f "$dist"/labgrid-bouncer_* "$dist/SHA256SUMS"
# The build environment is set in full: GOFLAGS from the caller could
# add build tags (teststop) or change the result otherwise.
for spec in amd64:amd64::amd64 arm64:arm64::arm64 armv7:arm:7:armhf; do
	name=${spec%%:*} rest=${spec#*:}
	goarch=${rest%%:*} rest=${rest#*:}
	goarm=${rest%%:*} debarch=${rest#*:}
	out=$dist/labgrid-bouncer_${filever}_linux_$name
	(cd "$root" && env -u GOFLAGS -u GOEXPERIMENT -u GOAMD64 -u GOARM64 \
		CGO_ENABLED=0 GOOS=linux GOARCH="$goarch" GOARM="$goarm" \
		go build -trimpath -buildvcs=false \
		-ldflags "-s -w -buildid= -X main.version=$VERSION" \
		-o "$out" ./cmd/labgrid-bouncer)
	chmod 0755 "$out"
	touch -d "@$SOURCE_DATE_EPOCH" "$out"
	if $debs; then
		sh "$here/deb/build.sh" "$out" "$debarch" "$debver" "$dist"
	fi
done
# The licence texts, for a binary that is downloaded on its own; the
# debs carry their copyright file.
lic=$dist/labgrid-bouncer_${filever}_LICENSES.txt
{
	cat <<EOF
labgrid-bouncer $VERSION
Source: https://github.com/Linutronix/labgrid-bouncer

labgrid-bouncer is licensed under Apache-2.0. The binary contains code
generated from labgrid's coordinator protocol file (internal/pb in the
source), which is licensed under LGPL-2.1-or-later. Both texts follow.

EOF
	printf '%s\n\n' "==== NOTICE ===="
	cat "$root/NOTICE"
	printf '\n'
	for l in Apache-2.0 LGPL-2.1-or-later; do
		printf '%s\n\n' "==== $l ===="
		cat "$root/LICENSES/$l.txt"
		printf '\n'
	done
} >"$lic"
chmod 0644 "$lic"
touch -d "@$SOURCE_DATE_EPOCH" "$lic"
(cd "$dist" && sha256sum labgrid-bouncer_* | LC_ALL=C sort -k 2 >SHA256SUMS)
chmod 0644 "$dist/SHA256SUMS"
touch -d "@$SOURCE_DATE_EPOCH" "$dist/SHA256SUMS"
