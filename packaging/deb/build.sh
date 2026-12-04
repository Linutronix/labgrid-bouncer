#!/bin/sh

# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# Builds the deb of one binary: build.sh BINARY DEBARCH DEBVERSION OUTDIR
# Environment: SOURCE_DATE_EPOCH (file and archive times), DEB_MAINTAINER.
# Every time, owner, mode and order in the archive comes from these
# inputs alone, so two builds of the same binary give the same deb.
set -eu
bin=$1 arch=$2 ver=$3 out=$4
: "${SOURCE_DATE_EPOCH:?}" "${DEB_MAINTAINER:?}"
# One line "Name <address>": anything else would add or break fields
# of the control file.
if ! printf '%s\n' "$DEB_MAINTAINER" | grep -Eqx '[^<>]+ <[^<>[:space:]]+@[^<>[:space:]]+>' ||
	[ "$(printf '%s\n' "$DEB_MAINTAINER" | wc -l)" -ne 1 ]; then
	echo "build.sh: DEB_MAINTAINER must be one line \"Name <address>\"" >&2
	exit 1
fi
export SOURCE_DATE_EPOCH
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
pkg=$stage/labgrid-bouncer
doc=$pkg/usr/share/doc/labgrid-bouncer

umask 022
mkdir -p "$pkg/DEBIAN" "$pkg/usr/bin" "$doc" "$pkg/usr/share/lintian/overrides"
cp "$bin" "$pkg/usr/bin/labgrid-bouncer"
cp "$here/copyright" "$doc/copyright"
gzip -9n <"$root/README.md" >"$doc/README.md.gz"
gzip -9n <"$root/SECURITY.md" >"$doc/SECURITY.md.gz"
# The pages the README links to, at the paths it and they use, so
# that their links hold; releasing.md is for maintainers.
mkdir "$doc/docs"
for f in "$root"/docs/*.md; do
	case ${f##*/} in releasing.md) continue ;; esac
	gzip -9n <"$f" >"$doc/docs/${f##*/}.gz"
done
gzip -9n <"$root/CHANGELOG.md" >"$doc/changelog.gz"
date=$(LC_ALL=C date -u -d "@$SOURCE_DATE_EPOCH" '+%a, %d %b %Y %H:%M:%S +0000')
printf '%s\n' \
	"labgrid-bouncer ($ver) unstable; urgency=medium" '' \
	"  * Built from the upstream sources; changes are in changelog.gz." '' \
	" -- $DEB_MAINTAINER  $date" | gzip -9n >"$doc/changelog.Debian.gz"
cp "$here/lintian-overrides" "$pkg/usr/share/lintian/overrides/labgrid-bouncer"
for f in postinst prerm postrm; do
	cp "$here/$f" "$pkg/DEBIAN/$f"
done

find "$pkg" -type d -exec chmod 0755 {} +
find "$pkg" -type f -exec chmod 0644 {} +
chmod 0755 "$pkg/usr/bin/labgrid-bouncer" "$pkg/DEBIAN/postinst" "$pkg/DEBIAN/prerm" "$pkg/DEBIAN/postrm"

size=$(du -sk --apparent-size "$pkg/usr" | cut -f1)
maint=$(printf '%s\n' "$DEB_MAINTAINER" | sed 's/[\\&|]/\\&/g')
sed -e "s|@VERSION@|$ver|" -e "s|@ARCH@|$arch|" -e "s|@SIZE@|$size|" \
	-e "s|@MAINTAINER@|$maint|" "$here/control" >"$pkg/DEBIAN/control"
chmod 0644 "$pkg/DEBIAN/control"
(cd "$pkg" && find usr -type f | LC_ALL=C sort | xargs md5sum) >"$pkg/DEBIAN/md5sums"
chmod 0644 "$pkg/DEBIAN/md5sums"

find "$pkg" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
mkdir -p "$out"
# GitHub renames release files with "~" in their names; the file name
# has "-" there, the package version inside keeps the "~".
file=labgrid-bouncer_$(printf '%s' "$ver" | tr '~' '-')_$arch.deb
dpkg-deb --root-owner-group -Zxz --build "$pkg" "$out/$file" >/dev/null
