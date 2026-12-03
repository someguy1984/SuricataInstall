#!/usr/bin/env bash
# Health check for the native Tetragon install (local_install.sh). Read-only: changes nothing.
#
#   sudo ./check.sh            standard checks, takes a couple of seconds
#   sudo ./check.sh --canary   also reads one byte of /etc/shadow and confirms the alert
#                              travels the whole way: policy -> Tetragon -> journal copy.
#                              This leaves one real "sensitive-files" entry behind
#                              (binary /usr/bin/head), which is the point of the test.
#
# Exit status is non-zero if anything fails. Warnings don't affect it.
set -uo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=config.sh
source "$DIR/config.sh"

ETC=/etc/tetragon
CANARY=0
for arg in "$@"; do
	case $arg in
	--canary) CANARY=1 ;;
	*)
		echo "Unknown option: $arg"
		exit 2
		;;
	esac
done

[[ $EUID -eq 0 ]] || {
	echo "Run as root (sudo $0)"
	exit 1
}

if [[ -t 1 ]]; then G=$'\e[32m' Y=$'\e[33m' R=$'\e[31m' B=$'\e[1m' N=$'\e[0m'; else G='' Y='' R='' B='' N=''; fi
PASS=0 WARN=0 FAIL=0
pass() {
	echo "  ${G}PASS${N} $*"
	PASS=$((PASS + 1))
}
warn() {
	echo "  ${Y}WARN${N} $*"
	WARN=$((WARN + 1))
}
fail() {
	echo "  ${R}FAIL${N} $*"
	FAIL=$((FAIL + 1))
}
info() { echo "       $*"; }
section() {
	echo
	echo "${B}== $* ==${N}"
}

section "Services"
if systemctl is-active --quiet tetragon; then pass "tetragon.service is active"; else fail "tetragon.service is not active: nothing is being recorded"; fi
systemctl is-enabled --quiet tetragon 2>/dev/null || warn "tetragon.service is not enabled at boot"
if tetra status 2>/dev/null | grep -q 'running'; then
	pass "Tetragon answers on its socket"
else
	fail "Tetragon does not answer on its socket (tetra status)"
fi
if [[ -f /etc/systemd/system/tetragon.service.d/boot-gate.conf ]]; then
	pass "Boot gate installed (services wait until Tetragon is recording)"
	[[ -x /usr/local/libexec/tetragon-wait-ready ]] ||
		fail "boot gate is installed but /usr/local/libexec/tetragon-wait-ready is missing: tetragon.service will fail to start"
	[[ -f /etc/systemd/system/tetragon.service.d/shutdown.conf ]] ||
		warn "tetragon.service.d/shutdown.conf is missing (local_install.sh restores it)"
else
	warn "No boot gate: whatever starts before Tetragon at boot goes unrecorded (local_install.sh without --no-boot-gate)"
fi
if systemctl is-active --quiet tetragon-alerts; then
	pass "tetragon-alerts.service is copying policy hits into the journal"
else
	fail "tetragon-alerts.service is not active: policy hits exist only in $TETRAGON_LOG_DIR"
fi
systemctl is-enabled --quiet tetragon-alerts 2>/dev/null ||
	warn "tetragon-alerts.service is not enabled at boot: policy hits stop reaching the journal after the next reboot"

section "Policies"
mapfile -t want < <(sed -n 's/^  name: *"\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$ETC"/tetragon.tp.d/*.yaml 2>/dev/null | sort -u)
# "name<TAB>state" per loaded policy, from the JSON listing. The text table's columns move
# between releases: v1.8 added DOMAIN before STATE and prints the hooks of a partly loaded
# policy as extra rows, which turned all 16 policies into false "is static" failures.
# A policy that is partly loaded only because this kernel lacks a hook counts as enabled:
# Tetragon allows a missing call only where the policy says ignore.callNotFound
# (kernel-tampering lists security_bpf_map_alloc, which Linux 6.9 replaced).
loaded=$(tetra tracingpolicy list -o json 2>/dev/null | python3 -I -c '
import json, sys
try:
    policies = json.load(sys.stdin).get("policies") or []
except ValueError:
    sys.exit()
for p in policies:
    state = p.get("state", "?").removeprefix("TP_STATE_").lower()
    hooks = p.get("hook_statuses") or []
    skipped = [h for h in hooks if h.get("state") == "STATUS_CALL_NOT_FOUND"]
    broken = [h.get("hook_description", "?") + ": " + h.get("state", "?").removeprefix("STATUS_").lower()
              for h in hooks if h.get("state") not in ("STATUS_LOADED", "STATUS_CALL_NOT_FOUND")]
    if broken:
        state += " (" + ", ".join(broken) + ")"
    elif state == "partially_enabled" and skipped:
        state = "enabled"
    print(p.get("name", "?"), state, sep="\t")
')
if [[ ${#want[@]} -eq 0 ]]; then
	fail "No policies in $ETC/tetragon.tp.d"
fi
bad=0
for name in "${want[@]}"; do
	state=$(awk -F'\t' -v n="$name" '$1 == n { print $2 }' <<<"$loaded")
	if [[ $state != enabled ]]; then
		fail "Policy '$name' is ${state:-not loaded}"
		bad=1
	fi
done
[[ ${#want[@]} -gt 0 && $bad -eq 0 ]] && pass "All ${#want[@]} policies are loaded and enabled"
while IFS=$'\t' read -r name _; do
	[[ -n $name ]] || continue
	printf '%s\n' "${want[@]}" | grep -qxF -- "$name" || warn "Policy '$name' is loaded but is not in $ETC/tetragon.tp.d (added by hand?)"
done <<<"$loaded"

section "Configuration"
[[ $(stat -c '%U:%a' "$ETC" 2>/dev/null) == root:700 ]] && pass "$ETC is root-only (what is watched can't be read by other users)" ||
	warn "$ETC is $(stat -c '%U %a' "$ETC" 2>/dev/null): the policies and denylist are readable by others (re-run local_install.sh)"

# Installed copies against the ones next to this script (the checkout, or the root-owned reference copy)
if [[ -d $DIR/policies && -r $ETC/watch-user ]]; then
	tmp=$(mktemp -d)
	if WATCH_USER=$(cat "$ETC/watch-user") render_policies "$tmp" 2>/dev/null; then
		if diff -rq "$tmp" "$ETC/tetragon.tp.d" >/dev/null 2>&1; then
			pass "Installed policies match $DIR/policies (watching $(cat "$ETC/watch-user")'s home)"
		else
			warn "Installed policies differ from $DIR/policies (re-run local_install.sh?)"
		fi
	else
		warn "Could not fill in the policies for user '$(cat "$ETC/watch-user")' to compare them"
	fi
	rm -rf "$tmp"
else
	warn "$ETC/watch-user is missing: installed before the policies were per-user (re-run local_install.sh)"
fi
if [[ -r $DIR/export-denylist.jsonl ]]; then
	if diff -q <(grep -vE '^\s*(#|$)' "$DIR/export-denylist.jsonl") "$ETC/tetragon.conf.d/export-denylist" >/dev/null 2>&1; then
		pass "Export denylist matches $DIR/export-denylist.jsonl"
	else
		warn "Export denylist differs from $DIR/export-denylist.jsonl (re-run local_install.sh?)"
	fi
fi
# A denylist line without an event type or policy also hides that process's policy hits
if [[ -r $ETC/tetragon.conf.d/export-denylist ]]; then
	loose=$(python3 -I -c '
import json, sys
for line in open(sys.argv[1]):
    line = line.strip()
    if not line:
        continue
    try:
        f = json.loads(line)
    except ValueError:
        print("unparsable: " + line[:80]); continue
    if not f.get("event_set") and not f.get("policy_names"):
        print(line[:100])
' "$ETC/tetragon.conf.d/export-denylist")
	if [[ -z $loose ]]; then
		pass "Every denylist line is limited to an event type or one policy"
	else
		warn "Denylist lines that hide everything a matching process does, policy hits included:"
		sed 's/^/       /' <<<"$loose"
	fi
fi

# The health endpoint (:6789) answers on every interface unless local_install.sh pinned it
if command -v ss >/dev/null; then
	open=$(ss -Hltn 'sport = :6789' 2>/dev/null | awk '{ print $4 }' | grep -vE '^(127\.|\[::1\])' | paste -sd' ' -)
	[[ -z $open ]] && pass "Tetragon's health endpoint is not reachable from the network" ||
		warn "Tetragon's health endpoint listens on $open (re-run local_install.sh to keep it on 127.0.0.1)"
fi

section "Event log"
LOG=$TETRAGON_LOG_DIR/tetragon.log
if [[ -s $LOG ]]; then
	age=$(($(date +%s) - $(stat -c %Y "$LOG")))
	[[ $age -lt 600 ]] && pass "tetragon.log written ${age}s ago" || warn "tetragon.log not written for ${age}s"
	[[ $(stat -c %a "$LOG") == 600 ]] && pass "tetragon.log is root-only (600)" || warn "tetragon.log is mode $(stat -c %a "$LOG"), expected 600"
	# The rotated files hold the same command lines as the live one
	loose=$(find "$TETRAGON_LOG_DIR" -maxdepth 1 -type f -name 'tetragon*' ! -perm 600 | wc -l)
	[[ $loose -eq 0 ]] && pass "Every rotated log is root-only too" ||
		warn "$loose log file(s) in $TETRAGON_LOG_DIR are not mode 600: chmod 600 $TETRAGON_LOG_DIR/tetragon*"
	info "Size: $(du -sh "$TETRAGON_LOG_DIR" | cut -f1) in $TETRAGON_LOG_DIR ($(find "$TETRAGON_LOG_DIR" -maxdepth 1 -name 'tetragon*' | wc -l) file(s))"
else
	fail "$LOG is missing or empty"
fi

if [[ -f /etc/systemd/system/tetragon-viewer.service ]]; then
	section "Web viewer"
	if systemctl is-active --quiet tetragon-viewer; then pass "tetragon-viewer.service is active"; else warn "tetragon-viewer.service is not active"; fi
	systemctl is-enabled --quiet tetragon-viewer 2>/dev/null || warn "tetragon-viewer.service is not enabled at boot"
	if command -v curl >/dev/null && systemctl is-active --quiet tetragon-viewer; then
		code=$(curl -s -o /dev/null -m 3 -w '%{http_code}' "http://127.0.0.1:$VIEWER_PORT/auth")
		case $code in
		403) pass "The viewer refuses the event stream without its token" ;;
		204) warn "The viewer serves the event log to any local program (no token; re-run local_install.sh)" ;;
		404) warn "The viewer is an older version that serves the event log to any local program (re-run local_install.sh)" ;;
		*) warn "The viewer did not answer on 127.0.0.1:$VIEWER_PORT (HTTP $code)" ;;
		esac
	fi
fi

if [[ $CANARY -eq 1 ]]; then
	section "Canary"
	since=$(date '+%Y-%m-%d %H:%M:%S')
	head -c 1 /etc/shadow >/dev/null
	found=0
	for _ in $(seq 20); do
		if journalctl -t tetragon-alerts --since "$since" -o cat --no-pager 2>/dev/null |
			grep '"policy_name":"sensitive-files"' | grep -q '"binary":"/usr/bin/head"'; then
			found=1
			break
		fi
		sleep 0.5
	done
	if [[ $found -eq 1 ]]; then
		pass "Reading /etc/shadow raised a sensitive-files alert that reached the journal"
	else
		fail "Reading /etc/shadow did not produce an alert in the journal within 10 s (journalctl -t tetragon-alerts)"
	fi
fi

section "Summary"
echo "  ${G}$PASS passed${N}, ${Y}$WARN warning(s)${N}, ${R}$FAIL failure(s)${N}"
[[ $FAIL -eq 0 ]] || exit 1
