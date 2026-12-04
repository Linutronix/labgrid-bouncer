#!/bin/sh

# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# Prints the dpkg version for a "git describe --tags --always --dirty"
# output and the number of commits up to HEAD:
#   v1.2.3                 1.2.3-1
#   v1.2.3-rc1             1.2.3~rc1-1
#   v1.2.3-4-gabc1234      1.2.3+git4.abc1234-1
#   abc1234 (no tag)       0~git57.abc1234-1
#   ...-dirty              ...+dirty-1
#   anything else          0~dev-1
# A build past a tag sorts after the tag and before the next one, a
# pre-release before its release, a build without any tag before
# every tagged one; untagged builds of one branch sort by commit count.
set -eu
d=${1:-}
n=${2:-0}
case $n in '' | *[!0-9]*) n=0 ;; esac
dirty=
case $d in *-dirty) d=${d%-dirty} dirty=+dirty ;; esac
d=${d#v}
past=
if printf '%s\n' "$d" | grep -Eq -- '-[0-9]+-g[0-9a-f]{4,40}$'; then
	past=${d##*-g}
	d=${d%-g*}
	past=+git${d##*-}.$past
	d=${d%-*}
fi
if printf '%s\n' "$d" | grep -Eq '^[0-9]+(\.[0-9]+)+(-[0-9A-Za-z.]+)?$'; then
	up=$(printf '%s' "$d" | tr - '~')$past
elif [ -z "$past" ] && printf '%s\n' "$d" | grep -Eq '^[0-9a-f]{4,40}$'; then
	up=0~git$n.$d
else
	up=0~dev
fi
printf '%s%s-1\n' "$up" "$dirty"
