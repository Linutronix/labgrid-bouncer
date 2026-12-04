#!/bin/sh

# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: Apache-2.0

# Runs every command of README.md in order and checks its output.
#
#   walkthrough.sh                 every section, from nothing
#   walkthrough.sh SECTION...      these sections, on what is running
#   walkthrough.sh --markdown      print the README's walk-through
#   walkthrough.sh --readme        write it into README.md
#   walkthrough.sh --check-readme  exit 1 if README.md is out of date
#
# The walk-through below is the single source of README.md's commands
# and expected output. In the expected output, a line "..." stands for
# lines left out and "<...>" (any text in angle brackets) for text
# that varies; every other line must appear as a whole line of the
# command's output, in any order.
set -u
cd "$(dirname "$0")" || exit 1

MODE=run
WANT=
case "${1:-}" in
--markdown) MODE=markdown ;;
--readme | --check-readme) MODE=${1#--} ;;
-h | --help)
	sed -n '2,/^[^#]/s/^# \{0,1\}//p' "$0"
	exit 0
	;;
-*)
	echo "walkthrough.sh: unknown option $1 (see --help)" >&2
	exit 2
	;;
*) [ $# = 0 ] || WANT=" $* " ;;
esac

ALL="start observe switch enforce inspect remove stop"
if [ "$MODE" = run ] && [ -n "$WANT" ]; then
	for s in $WANT; do
		case " $ALL " in
		*" $s "*) ;;
		*)
			echo "walkthrough.sh: no section $s; sections: $ALL" >&2
			exit 2
			;;
		esac
	done
fi

ESC=$(printf '\033')
CR=$(printf '\r')
SECTION=
N=0
FAILED=0
TMP=

# section NAME TITLE: the steps that follow belong to NAME.
section() {
	SECTION=$1
	if [ "$MODE" = run ]; then
		[ "$FAILED" != 0 ] || ! selected || printf '\n== %s\n' "$2"
	else
		printf '### %s\n\n' "$2"
	fi
}

selected() {
	case "${WANT:- $ALL }" in *" $SECTION "*) return 0 ;; esac
	return 1
}

# say TEXT: a paragraph of the README.
say() {
	[ "$MODE" = run ] || printf '%s\n\n' "$1"
}

# step [-x STATUS] [-w SECONDS] [-i INPUT] TITLE COMMAND [OUTPUT]
#   -x  the exit status COMMAND must give (default 0)
#   -w  retry for up to SECONDS until the output and status are right
#   -i  shell code whose output is COMMAND's input, as a person would
#       type it (the README says what to type)
# OUTPUT is the expected output as the README shows it.
step() {
	want_status=0 wait=0 input=
	while :; do
		case "$1" in
		-x) want_status=$2 && shift 2 ;;
		-w) wait=$2 && shift 2 ;;
		-i) input=$2 && shift 2 ;;
		*) break ;;
		esac
	done
	title=$1 cmd=$2 expect=${3:-}
	N=$((N + 1))
	if [ "$MODE" != run ]; then
		printf '```\n%s\n```\n\n' "$cmd"
		[ -z "$expect" ] || printf '```\n%s\n```\n\n' "$expect"
		return
	fi
	selected || return 0
	[ "$FAILED" = 0 ] || return 0
	printf '[%d] %s ... ' "$N" "$title"
	t0=$(date +%s)
	deadline=$((t0 + wait))
	while :; do
		if [ -n "$input" ]; then
			(eval "$input") | sh -c "$cmd" >"$TMP/raw" 2>&1
		else
			sh -c "$cmd" </dev/null >"$TMP/raw" 2>&1
		fi
		status=$?
		# Without escape sequences and carriage returns, as on a terminal.
		sed -e "s/$ESC\[[0-9;?]*[A-Za-z]//g" -e "s/$CR//g" "$TMP/raw" >"$TMP/out"
		printf '%s\n' "$expect" >"$TMP/expect"
		missing=$(check_lines "$TMP/expect" "$TMP/out")
		if [ "$status" = "$want_status" ] && [ -z "$missing" ]; then
			echo "ok ($(($(date +%s) - t0)) s)"
			return 0
		fi
		[ "$(date +%s)" -lt "$deadline" ] || break
		sleep 0.5
	done
	FAILED=1
	echo "FAILED"
	{
		echo
		echo "walkthrough.sh: step $N failed: $title"
		echo "  command: $cmd"
		[ "$status" = "$want_status" ] ||
			echo "  exit status: $status, want $want_status"
		[ -z "$missing" ] || printf '  missing in the output:\n%s\n' "$missing"
		[ "$wait" = 0 ] || echo "  (retried for $wait s)"
		echo "  output:"
		sed 's/^/    | /' "$TMP/out"
	} >&2
}

# check_lines EXPECT OUTPUT prints each expected line that no line of
# OUTPUT matches (both compared without leading and trailing blanks).
check_lines() {
	awk -v out="$2" '
	function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
	function matches(line, pat,    n, parts, i, p, rest, last) {
		n = split(pat, parts, /<[^<>]*>/)
		if (n == 1) return line == pat
		if (substr(line, 1, length(parts[1])) != parts[1]) return 0
		rest = substr(line, length(parts[1]) + 1)
		for (i = 2; i < n; i++) {
			if (parts[i] == "") continue
			p = index(rest, parts[i])
			if (p == 0) return 0
			rest = substr(rest, p + length(parts[i]))
		}
		last = parts[n]
		return length(rest) >= length(last) &&
			substr(rest, length(rest) - length(last) + 1) == last
	}
	BEGIN { while ((getline l < out) > 0) lines[++nl] = trim(l) }
	{
		pat = trim($0)
		if (pat == "" || pat == "...") next
		found = 0
		for (i = 1; i <= nl && !found; i++) found = matches(lines[i], pat)
		if (!found) print "    " pat
	}' "$1"
}

walkthrough() {
	section start "Start"

	say 'Build the image and start the three containers. The first build
downloads Debian packages, labgrid from PyPI and Go modules and takes
a few minutes; later starts take seconds. `--wait` returns once every
container reports healthy: rack-01 when `setup` has completed, the
daemon has its first picture of the coordinator and the exporter has
published both boards; the laptop when both places exist.'

	step 'start the three containers' \
		'docker compose up -d --build --wait' \
		'...
Container quickstart-coordinator-1  Healthy
Container quickstart-rack-01-1  Healthy
Container quickstart-laptop-1  Healthy'

	step 'all three are healthy' \
		'docker compose ps --format "{{.Service}}: {{.Status}}"' \
		'coordinator: Up <...> (healthy)
laptop: Up <...> (healthy)
rack-01: Up <...> (healthy)'

	say 'At its first start rack-01 created a throwaway certificate
authority, issued certificates to alice and bob, and ran
`labgrid-bouncer setup --coordinator coordinator:20408`. Without
systemd, setup prints the unit a real host would run and the findings
of `check-setup`:'

	step 'setup ran in observe mode' \
		'docker compose logs --no-log-prefix rack-01' \
		'rack-01: running labgrid-bouncer setup --coordinator coordinator:20408
...
systemd is not running; this is the unit labgrid-bouncer needs:
...
set up in observe mode
...
summary: 12 ok, 5 info, 1 warn, 0 open, 0 error
rack-01: ready'

	section observe "Observe mode: nobody is refused yet"

	say 'In observe mode the bouncer answers sshd as the host did before,
and the daemon records what enforce mode would have done.'

	step 'the daemon runs in observe mode' \
		'docker compose exec rack-01 labgrid-bouncer status' \
		'mode: observe
host: rack-01
coordinator: connected'

	say 'alice holds no place, and still gets in:'

	step 'alice logs in without a place and is admitted' \
		'docker compose exec -u alice laptop ssh rack-01 id -un' \
		'alice'

	say 'The report shows that enforce mode would have refused her. The
entry is written up to half a second after the login; if the counts
are still 0, run it again.'

	step -w 10 'the report shows the would-deny' \
		'docker compose exec rack-01 labgrid-bouncer report' \
		'covers <...>
login attempts: 1
would be admitted: 0
would be refused: 1
would be ended: 0

login attempts by user:
    user   admitted  refused  last refused
  * alice         0        1  <...>

refused, by user and reason:
  * alice  1  holds no place on this host
...'

	section switch "Switch to enforce"

	say 'Set `mode = "enforce"` in the configuration, then restart the
daemon, which reads the file only at start. On a host with systemd
the second command is `systemctl restart labgrid-bouncer.service`;
here a loop in rack-01 starts `labgrid-bouncer serve` again.'

	step 'set mode = "enforce"' \
		"docker compose exec rack-01 sed -i 's/^mode = \"observe\"/mode = \"enforce\"/' /etc/labgrid-bouncer/config.toml"

	step 'restart the daemon' \
		"docker compose exec rack-01 pkill -f 'labgrid-bouncer serve'"

	step -w 15 'the daemon runs in enforce mode' \
		'docker compose exec rack-01 labgrid-bouncer status' \
		'mode: enforce
host: rack-01
coordinator: connected'

	section enforce "Enforce mode: a place opens the host"

	step -x 255 'alice holds no place and is refused' \
		'docker compose exec -u alice laptop ssh rack-01 id -un' \
		'alice@rack-01: Permission denied (publickey).'

	say 'alice acquires board-01 with the stock labgrid client and logs
in:'

	step 'alice acquires board-01' \
		'docker compose exec -u alice laptop labgrid-client -p board-01 acquire' \
		'acquired place board-01'

	step 'alice holds board-01 and is admitted' \
		'docker compose exec -u alice laptop ssh rack-01 id -un' \
		'alice'

	say 'She opens the board'"'"'s serial console. The exporter runs with
`--isolated`, so labgrid reaches the console through ssh to rack-01,
which the bouncer admits because alice holds board-01. Press Enter:
the board answers with its banner and a login prompt. Leave with
Ctrl-\ and then `quit` and Enter.'

	step -i 'sleep 2; printf "\r"; sleep 3; printf "\034"; sleep 1; printf "quit\r"; sleep 2' \
		'alice opens the console of board-01' \
		'docker compose exec -u alice laptop labgrid-client -p board-01 console' \
		'connecting to NetworkSerialPort(<...>) calling /usr/bin/microcom -s 115200 -t localhost:<port>
...
Escape character: Ctrl-\
Type the escape character to get to the prompt.

Welcome to board-01, a simulated board on rack-01'

	say 'bob holds nothing and cannot log in to rack-01 at all:'

	step -x 255 'bob holds nothing and is refused' \
		'docker compose exec -u bob laptop ssh rack-01 id -un' \
		'bob@rack-01: Permission denied (publickey).'

	say 'alice opens a session that stays open, in the background; its
output goes to a file on the laptop. The daemon lists it:'

	step 'alice opens a session that stays open' \
		"docker compose exec -d -u alice laptop sh -c 'ssh rack-01 sleep 3600 >/tmp/alice-ssh.log 2>&1; echo \"ssh exited with status \$?\" >>/tmp/alice-ssh.log'"

	step -w 15 'the daemon lists the place and the session' \
		'docker compose exec rack-01 labgrid-bouncer status' \
		'mode: enforce
host: rack-01
coordinator: connected

places held on this host:
  board-01  held by laptop/alice

sessions:
  alice (alice) pid <pid> since <time>'

	say 'alice releases board-01, and the daemon ends her session on
rack-01 within about a second:'

	step 'alice releases board-01' \
		'docker compose exec -u alice laptop labgrid-client -p board-01 release' \
		'released place board-01'

	step -w 10 'alice'"'"'s session has ended' \
		'docker compose exec laptop cat /tmp/alice-ssh.log' \
		'Connection to rack-01 closed by remote host.
ssh exited with status 255'

	section inspect "Look at the host"

	say '`status --user` gives the daemon'"'"'s answer for one person:'

	step 'status for alice' \
		'docker compose exec rack-01 labgrid-bouncer status --user alice' \
		'mode: enforce
host: rack-01
coordinator: connected

alice: refused: holds no place on this host
this covers certificate logins to ordinary accounts; <...>'

	say '`check-setup` lists every finding with a level (lines shortened
here). In this example there is no error and no `open` finding; the
`info` and `warn` lines are expected, see "What check-setup reports
here" below.'

	step 'check-setup' \
		'docker compose exec rack-01 labgrid-bouncer check-setup' \
		'ok    mode: enforce
ok    binary: /usr/local/bin/labgrid-bouncer is owned by root <...>
ok    command user: labgrid-bouncer, primary group labgrid-bouncer, nobody else
ok    daemon: running in enforce mode, picture complete, exporters rack-01, 0
ok    check as labgrid-bouncer: runs, reads the configuration and reaches the
info  sshd settings are read from its files as they are now; <...>
info  sshd: its files and the directories they are read from are not newer than
ok    Match blocks: none that depends on the connection sets a keyword that
ok    sshd: sshd asks the bouncer through the principals and keys commands for
ok    authorized_keys: no account in /etc/passwd has an active line in
ok    password logins: off for every account in /etc/passwd
ok    other login methods: hostbased, GSSAPI and Kerberos are off for every
ok    resources: labgrid clients reach every resource through ssh to this host
info  resources: their ports may still listen on the network, and check-setup
warn  root is in neither accounts nor exempt_accounts: <...>
ok    SELinux: not enforcing
summary: 12 ok, 3 info, 1 warn, 0 open, 0 error'

	section remove "Remove"

	say '`remove` deletes the drop-in, reloads sshd and removes the
service user. Without systemd it cannot stop the daemon, so stop it
yourself, as its output says. Logins then follow the host'"'"'s
previous rule again: alice gets in without a place.'

	step 'remove' \
		'docker compose exec rack-01 labgrid-bouncer remove' \
		'done: remove /etc/ssh/sshd_config.d/00-labgrid-bouncer.conf, test sshd'"'"'s configuration with sshd -t and reload sshd
...
removed; sshd decides logins as it did before setup. Open ssh sessions were not touched'

	step 'stop the daemon' \
		"docker compose exec rack-01 pkill -f 'labgrid-bouncer serve'"

	step 'alice logs in without a place again' \
		'docker compose exec -u alice laptop ssh rack-01 id -un' \
		'alice'

	section stop "Stop"

	say 'This removes the containers, the network and the volumes with
the certificate authority and the keys:'

	step 'stop and remove everything' \
		'docker compose down -v' \
		'...
Volume quickstart_ca  Removed
Volume quickstart_keys  Removed'
}

BEGIN_MARK='<!-- walkthrough.sh begin: generated by "make quickstart-readme" from walkthrough.sh; do not edit -->'
END_MARK='<!-- walkthrough.sh end -->'

# readme prints README.md with the walk-through between the markers.
readme() {
	walkthrough >"$TMP/walk.md"
	awk -v b="$BEGIN_MARK" -v e="$END_MARK" -v walk="$TMP/walk.md" '
	$0 == b { print; print ""; while ((getline l < walk) > 0) print l; skip = 1; seen++; next }
	$0 == e { skip = 0; seen++ }
	!skip { print }
	END { if (seen != 2) { print "README.md: the walkthrough markers are missing" > "/dev/stderr"; exit 1 } }
	' README.md
}

TMP=$(mktemp -d) || exit 1
trap 'rm -rf "$TMP"' EXIT
trap 'exit 130' INT TERM

case $MODE in
markdown)
	walkthrough
	exit
	;;
readme)
	readme >"$TMP/README.md" || exit 1
	cat "$TMP/README.md" >README.md
	exit
	;;
check-readme)
	readme >"$TMP/README.md" || exit 1
	if ! cmp -s "$TMP/README.md" README.md; then
		diff -u README.md "$TMP/README.md" | head -40 >&2
		echo "examples/quickstart/README.md is out of date: run \"make quickstart-readme\"" >&2
		exit 1
	fi
	exit
	;;
esac

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
	echo "walkthrough.sh: needs Docker with Compose v2 (\"docker compose version\")" >&2
	exit 1
fi
if [ -z "$WANT" ] && [ -n "$(docker compose ps -a -q 2>/dev/null)" ]; then
	echo "walkthrough.sh: the quickstart is already running; the whole walk-through starts from nothing." >&2
	echo "Remove it with \"docker compose down -v\", or run single sections: $ALL" >&2
	exit 1
fi
start=$(date +%s)
walkthrough
if [ "$FAILED" != 0 ]; then
	echo "walkthrough.sh: stopped at the failed step; the containers are left running for a look (docker compose logs rack-01)." >&2
	exit 1
fi
printf '\nwalkthrough.sh: all steps passed in %d s\n' "$(($(date +%s) - start))"
