#!/bin/bash
# One machine, both halves: the EDR hub in a rootless Docker box and the EDR client on this machine itself, enrolled
# to that hub. A temporary setup for trying the kit on a laptop (Ubuntu 24.04 or 26.04). A real hub is its own droplet.
#
#   ./install_local_hub_docker_and_client.sh [--hub-only] [--yes] [-- CLIENT-FLAG ...]
#   ./install_local_hub_docker_and_client.sh --ui
#
#   --ui         open the hub's dashboard on this machine, once the hub is installed. The dashboard listens on the
#                box's own loopback only (a real hub is reached through an SSH tunnel), so this forwards
#                127.0.0.1:8450 here to it through `docker exec`, prints a one-time login link for a browser on this
#                machine, and runs until Ctrl-C. Nothing is installed or changed
#   --hub-only   stop after the hub box is installed and answers on this machine; the client is not touched
#   --yes        do not ask before going ahead (the client installer still asks its own question, and still waits
#                for its confirmation: see step 6)
#   -- FLAGS     flags for server_client/install.sh. Without them the client is installed with
#                --no-dns-lockdown --observe-only; flags given here replace those two. --droplet-id and, on a machine
#                with no nginx, --no-web are added unless they are given. If this machine already has a Suricata or a
#                Tetragon the client pre-flight refuses: give --no-suricata or --no-tetragon here.
#
# Run it from a checkout as your normal user, not with sudo: rootless Docker belongs to that user, and the script
# calls sudo itself for the steps that need root. The steps:
#   1 pre-flight                    nothing is changed before the question
#   2 make dist                     both release tarballs, from this checkout (the hub's list of agent builds and the
#                                   client must come from one build)
#   3 the hub's address             a dummy interface (edrhub0) on this machine holding 10.99.0.10/32. The agent refuses
#                                   a hub on a loopback address, and under rootless Docker a box's own address cannot
#                                   be reached from the machine, so the hub's ports are published on this address
#   4 the hub box                   image edr-hub-box (the mock's base stage: Ubuntu and systemd), network edr-hub-net
#                                   10.99.0.0/24, container edr-hub at 10.99.0.10 (the same address inside and out, so
#                                   the hub's certificate and its address list hold that one address)
#   5 the hub                       server_hub/install.sh from the tarball, inside the box
#   6 the client                    server_client/install.sh from the tarball, in local mode. It waits for
#                                   `sudo /usr/local/lib/edr-agent/install.sh --confirm` from a SECOND terminal and rolls
#                                   everything back after 600 s without it
#   7 enroll                        a token made in the box, carried in a root-only file, edr-agent enroll
#   8 checks                        the host is active at the hub, edr-check, edr-hub status
#
# Safe to run again: a step that is already done is kept (the address, the box, a healthy hub, an installed client,
# an enrolled agent). The hub's CA and database live in the box: `docker rm` destroys them, stop and start do not.
# The last lines it prints are the commands that remove everything.
#
# The box runs privileged (systemd needs it), which on a rootful Docker daemon is root on this machine: a rootful
# daemon is refused, as in mock/mock.sh. EDR_LOCAL_HUB_IP moves the address (the network is its /24).
# EDR_LOCAL_PUBLISH_IP publishes the ports elsewhere (127.0.0.1) and skips step 3: only with --hub-only, to try the
# hub half on a machine whose network must not change.
#
# Exit codes: 0 done, 2 a step failed, 3 refused (nothing changed), 64 usage error.
set -euo pipefail

SELF=$(readlink -f "$0")
HERE=$(dirname "$SELF")
REPO=$(dirname "$HERE")

HUB_IP=${EDR_LOCAL_HUB_IP:-10.99.0.10}
PUBLISH_IP=${EDR_LOCAL_PUBLISH_IP:-$HUB_IP}
HUB_PORT=8443
ENROLL_PORT=8444
BOX=edr-hub
NET=edr-hub-net
IMAGE=edr-hub-box
IFACE=edrhub0
BOX_DIST=/root/edr-dist                 # inside the box: the tarball and the unpacked tree
TOKEN_FILE=/root/edr-local-hub.token    # on this machine, root-only, removed after enrollment
MAX_DB=256M                             # the hub's disk pre-flight wants 15 times this free

usage() {
    awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$SELF" >&2
    exit "${1:-64}"
}
say() { printf '\n==> %s\n' "$*"; }
die() { echo "ERROR: $*" >&2; exit 2; }
refuse() { echo "REFUSED: $*" >&2; exit 3; }

HUB_ONLY=0 YES=0 UI=0 CLIENT_FLAGS=() CLIENT_FLAGS_GIVEN=0
while [[ $# -gt 0 ]]; do
    case $1 in
        --hub-only) HUB_ONLY=1 ;;
        --yes|-y) YES=1 ;;
        --ui) UI=1 ;;
        --) shift; CLIENT_FLAGS=("$@"); CLIENT_FLAGS_GIVEN=1; break ;;
        -h|--help) usage 0 ;;
        *) echo "unknown option: $1" >&2; usage ;;
    esac
    shift
done
[[ $HUB_ONLY -eq 0 || $CLIENT_FLAGS_GIVEN -eq 0 ]] || { echo "--hub-only installs no client: it takes no client flags" >&2; usage; }
[[ $UI -eq 0 || $HUB_ONLY$YES$CLIENT_FLAGS_GIVEN == 000 ]] || { echo "--ui only opens the dashboard: it takes no other option" >&2; usage; }
[[ $HUB_IP =~ ^([0-9]{1,3}\.){3}([0-9]{1,3})$ ]] || { echo "EDR_LOCAL_HUB_IP is not an IPv4 address: $HUB_IP" >&2; exit 64; }
LAST=${BASH_REMATCH[2]}
[[ $LAST -ge 2 && $LAST -le 254 ]] || { echo "EDR_LOCAL_HUB_IP must end in 2 to 254 (.1 is the Docker gateway): $HUB_IP" >&2; exit 64; }
HUB_NET=${HUB_IP%.*}.0/24
if [[ $PUBLISH_IP != "$HUB_IP" && $HUB_ONLY -eq 0 ]]; then
    echo "EDR_LOCAL_PUBLISH_IP is for --hub-only: the agent can only use the hub's own address ($HUB_IP)" >&2
    exit 64
fi

# The name of this machine at the hub (hub_common.HOST_NAME_RE: lower case, digits and hyphens, at most 62)
NAME=$(hostname -s 2>/dev/null | tr '[:upper:]' '[:lower:]' | tr -c 'a-z0-9\n' '-' | sed 's/^-*//' | cut -c1-62)
NAME=${NAME:-laptop}

# ---- helpers ---------------------------------------------------------------------------------------------------------
hubx() { docker exec "$BOX" "$@"; }

wait_ok() {   # wait_ok LIMIT-SECONDS COMMAND... : poll every 3 s; the last try's output is what a failure shows
    local limit=$1 i
    shift
    for ((i = 0; i < limit; i += 3)); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 3
    done
    "$@"
}

box_state() {   # running, exited, created, ... or absent
    local st
    if st=$(docker inspect -f '{{.State.Status}}' "$BOX" 2>/dev/null) && [[ -n $st ]]; then echo "$st"; else echo absent; fi
}
box_booted() { [[ $(hubx systemctl is-system-running 2>/dev/null || true) =~ ^(running|degraded)$ ]]; }
hub_healthy() { hubx edr-hub health; }
has_address() { [[ -n $(ip -o -4 addr show to "$HUB_IP/32" 2>/dev/null) ]]; }

# Another address of this machine inside the hub's /24: the box's network would shadow it
address_conflict() {
    ip -o -4 addr show | python3 -I -c '
import ipaddress, sys
net, hub = ipaddress.ip_network(sys.argv[1]), sys.argv[2]
for line in sys.stdin:
    f = line.split()
    if len(f) > 3 and f[2] == "inet":
        a = f[3].split("/")[0]
        if a != hub and ipaddress.ip_address(a) in net:
            print("%s on %s" % (a, f[1]))' "$HUB_NET" "$HUB_IP"
}

port_taken() {   # port_taken PORT : something on this machine listens where the box's port would be published
    ss -Hltn "sport = :$1" 2>/dev/null | awk '{print $4}' | grep -Eq "^(0\.0\.0\.0|\*|\[::\]|${PUBLISH_IP//./\\.}):$1\$"
}

# A TLS handshake with the hub's fleet port, from this machine through the published port
hub_answers() {
    python3 -I - "$PUBLISH_IP" "$HUB_PORT" <<'PY'
import socket, ssl, sys
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5) as raw, ctx.wrap_socket(raw):
    pass
PY
}

HOST_STATE_PY='
import json, sys
for line in sys.stdin:
    try:
        h = json.loads(line)
    except ValueError:
        continue
    if h.get("name") == sys.argv[1]:
        print(h.get("state", "unknown"))
        sys.exit(0)
sys.exit(1)'
host_state() { hubx edr-hub host list --all --json | python3 -I -c "$HOST_STATE_PY" "$NAME"; }
host_is_active() { [[ $(host_state) == active ]]; }

PENDING_TOKEN_PY='
import json, sys
for line in sys.stdin:
    try:
        t = json.loads(line)
    except ValueError:
        continue
    if t.get("name") == sys.argv[1] and t.get("state") == "pending":
        print(t.get("id", ""))'

client_installed() { [[ -f /usr/local/lib/edr-agent/VERSION ]] && systemctl is-active --quiet edr-agent; }
client_enrolled() { sudo test -e /var/lib/edr-agent/identity/current; }
has_flag() {   # has_flag FLAG : among the client flags given after --
    local f
    for f in "${CLIENT_FLAGS[@]}"; do [[ $f == "$1" ]] && return 0; done
    return 1
}

rootless_socket() {   # the rootless daemon's socket, when DOCKER_HOST is not set and there is no system one
    local rt
    if [[ -z ${DOCKER_HOST:-} && ! -S /var/run/docker.sock ]]; then
        rt=${XDG_RUNTIME_DIR:-/run/user/$(id -u)}
        if [[ -S $rt/docker.sock ]]; then export DOCKER_HOST=unix://$rt/docker.sock; fi
    fi
}

# ---- --ui: the hub's dashboard in a browser on this machine -------------------------------------------------------------
# The dashboard binds 127.0.0.1 inside the box and accepts only that Host name, so a published port could not reach
# it. Each connection to 127.0.0.1:PORT here is carried by one `docker exec -i` to a few lines of Python in the box
# that connect to the box's 127.0.0.1:PORT: the browser sees the same host and port as the dashboard does.
UI_RELAY_PY='
import os, socket, subprocess, sys, threading

box, port = sys.argv[1], int(sys.argv[2])
INNER = """
import os, socket, sys, threading
s = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=10)
s.settimeout(None)
def up():
    try:
        while True:
            b = os.read(0, 65536)
            if not b:
                break
            s.sendall(b)
    except OSError:
        pass
    try:
        s.shutdown(socket.SHUT_WR)
    except OSError:
        pass
threading.Thread(target=up, daemon=True).start()
try:
    while True:
        b = s.recv(65536)
        if not b:
            break
        while b:
            b = b[os.write(1, b):]
except OSError:
    pass
"""

def serve(conn):
    p = subprocess.Popen(["docker", "exec", "-i", box, "python3", "-I", "-c", INNER, str(port)],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=0)
    def up():
        try:
            while True:
                b = conn.recv(65536)
                if not b:
                    break
                p.stdin.write(b)
        except OSError:
            pass
        try:
            p.stdin.close()
        except OSError:
            pass
    threading.Thread(target=up, daemon=True).start()
    try:
        while True:
            b = os.read(p.stdout.fileno(), 65536)
            if not b:
                break
            conn.sendall(b)
    except OSError:
        pass
    finally:
        try:
            conn.close()
        except OSError:
            pass
        p.kill()
        p.wait()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
try:
    srv.bind(("127.0.0.1", port))
except OSError as e:
    sys.exit("ERROR: cannot listen on 127.0.0.1:%d on this machine (%s): is --ui already running?" % (port, e.strerror))
srv.listen(32)
try:
    while True:
        conn, _ = srv.accept()
        threading.Thread(target=serve, args=(conn,), daemon=True).start()
except KeyboardInterrupt:
    print()
'
if [[ $UI -eq 1 ]]; then
    [[ $EUID -ne 0 ]] || refuse "run this as your normal user, not as root or with sudo: rootless Docker belongs to that user"
    for tool in docker python3; do
        command -v "$tool" >/dev/null || refuse "the command $tool is missing"
    done
    rootless_socket
    [[ $(box_state) == running ]] || refuse "the hub box $BOX is not running: run this script without --ui first"
    UI_PORT=$(hubx edr-hub settings get ui_port 2>/dev/null | sed -n 's/^ui_port = \([0-9][0-9]*\).*/\1/p')
    UI_PORT=${UI_PORT:-8450}
    LINK=$(hubx edr-hub ui-login | head -n 1) || die "the hub made no login link (docker exec $BOX edr-hub status)"
    [[ $LINK == "http://127.0.0.1:$UI_PORT/"* ]] || die "the hub's login link is not for 127.0.0.1:$UI_PORT (its ui_host is set): $LINK"
    cat <<UI

The hub's dashboard is forwarded to 127.0.0.1:$UI_PORT on this machine. Open this link in a browser here
(one use, valid for 10 minutes; the page then holds a session until it has been idle too long):

    $LINK

Ctrl-C ends the forwarding. Run this again for a new link.
UI
    exec python3 -I -c "$UI_RELAY_PY" "$BOX" "$UI_PORT"
fi

# ---- 1. pre-flight: nothing is changed here ----------------------------------------------------------------------------
say "Step 1: pre-flight"
[[ $EUID -ne 0 ]] || refuse "run this as your normal user, not as root or with sudo: rootless Docker belongs to that user, and the script calls sudo itself"
for tool in docker make python3 ip ss tar sha256sum awk; do
    command -v "$tool" >/dev/null || refuse "the command $tool is missing"
done
[[ -f $HERE/mock/Dockerfile && -f $HERE/server_hub/install.sh && -f $HERE/server_client/install.sh && -f $REPO/Makefile ]] \
    || refuse "this is not a checkout of the repository: $REPO"

# shellcheck source=/dev/null
OS_ID=$(. /etc/os-release && printf '%s' "${ID:-}")
# shellcheck source=/dev/null
OS_VER=$(. /etc/os-release && printf '%s' "${VERSION_ID:-}")
if [[ $OS_ID == ubuntu && $OS_VER =~ ^(24\.04|26\.04)$ ]]; then
    UBUNTU_TAG=$OS_VER
elif [[ $HUB_ONLY -eq 1 ]]; then
    UBUNTU_TAG=26.04
else
    refuse "the client supports Ubuntu 24.04 and 26.04 (found: ${OS_ID:-unknown} $OS_VER); --hub-only still works here"
fi

rootless_socket
SEC=$(docker info -f '{{.SecurityOptions}}' 2>/dev/null) || refuse "the Docker daemon does not answer for $(id -un) (docker info)"
[[ $SEC == *rootless* ]] || refuse "this Docker daemon is not rootless, and the hub box runs privileged: on a rootful daemon that is root on this machine. Set up rootless Docker (dockerd-rootless-setuptool.sh install)"

CONFLICT=$(address_conflict)
[[ -z $CONFLICT ]] || refuse "this machine has an address inside $HUB_NET ($CONFLICT): choose another with EDR_LOCAL_HUB_IP=A.B.C.D"
BOX_WAS=$(box_state)
if [[ $BOX_WAS == absent ]]; then
    for p in "$HUB_PORT" "$ENROLL_PORT"; do
        ! port_taken "$p" || refuse "something on this machine already listens on port $p"
    done
fi
if [[ $HUB_ONLY -eq 0 ]]; then
    command -v sudo >/dev/null || refuse "the command sudo is missing"
fi
echo "ok: $(id -un), rootless Docker, Ubuntu ${OS_VER:-?}; the hub box is ${BOX_WAS}"

cat <<PLAN

This will:
  2  make dist in $REPO
  3  $(if [[ $PUBLISH_IP != "$HUB_IP" ]]; then echo "(skipped: ports published on $PUBLISH_IP)"; elif has_address; then echo "keep $HUB_IP on this machine"; else echo "add the dummy interface $IFACE with $HUB_IP/32 (sudo)"; fi)
  4  $(if [[ $BOX_WAS == absent ]]; then echo "build $IMAGE:$UBUNTU_TAG, create the network $NET ($HUB_NET) and the box $BOX, ports $HUB_PORT and $ENROLL_PORT on $PUBLISH_IP"; else echo "keep the box $BOX ($BOX_WAS)"; fi)
  5  install the hub inside the box (kept if it is healthy)
PLAN
if [[ $HUB_ONLY -eq 0 ]]; then
    cat <<PLAN
  6  install the client on THIS machine (sudo; kept if it is installed). It prints its own plan and asks again
  7  enroll this machine as "$NAME" at $HUB_IP:$HUB_PORT
  8  check both
PLAN
fi
if [[ $YES -eq 0 ]]; then
    [[ -t 0 ]] || refuse "no terminal to ask on: use --yes to go ahead"
    read -rp "Go ahead? [y/N] " answer
    [[ $answer == y || $answer == Y ]] || { echo "Aborted: nothing was changed."; exit 3; }
fi

# ---- 2. the tarballs ---------------------------------------------------------------------------------------------------
say "Step 2: make dist"
make -C "$REPO" dist || die "make dist failed"
HUB_TB=$REPO/dist/hub/edr-hub-$(cat "$REPO/dist/hub/VERSION").tar.gz
CLIENT_TB=$REPO/dist/client/edr-client-$(cat "$REPO/dist/client/VERSION").tar.gz
[[ -f $HUB_TB && -f $CLIENT_TB ]] || die "make dist did not leave $HUB_TB and $CLIENT_TB"

# ---- 3. the hub's address on this machine ------------------------------------------------------------------------------
say "Step 3: the hub's address on this machine"
if [[ $PUBLISH_IP != "$HUB_IP" ]]; then
    echo "skipped: the ports are published on $PUBLISH_IP (EDR_LOCAL_PUBLISH_IP)"
elif has_address; then
    echo "$HUB_IP is already on this machine: kept"
else
    if command -v nmcli >/dev/null && systemctl is-active --quiet NetworkManager; then
        if ! nmcli -t -f NAME connection show | grep -qx "$IFACE"; then
            sudo nmcli connection add type dummy ifname "$IFACE" con-name "$IFACE" \
                ipv4.method manual ipv4.addresses "$HUB_IP/32" ipv6.method disabled >/dev/null \
                || echo "nmcli could not add the connection $IFACE"
        fi
        sudo nmcli connection up "$IFACE" >/dev/null 2>&1 || true
        wait_ok 9 has_address || true
    fi
    if ! has_address; then
        echo "NetworkManager did not bring $IFACE up: adding it with ip (this one is lost at a reboot)"
        sudo ip link add "$IFACE" type dummy 2>/dev/null || true
        sudo ip addr add "$HUB_IP/32" dev "$IFACE" || die "could not add $HUB_IP/32 to $IFACE"
        sudo ip link set "$IFACE" up
    fi
    has_address || die "$HUB_IP is still not on this machine"
    echo "$IFACE holds $HUB_IP/32"
fi

# ---- 4. the hub box ----------------------------------------------------------------------------------------------------
say "Step 4: the hub box"
case $BOX_WAS in
    absent)
        docker build --target base --build-arg "UBUNTU_TAG=$UBUNTU_TAG" -t "$IMAGE:$UBUNTU_TAG" "$HERE/mock" || die "the image did not build"
        if ! docker network inspect "$NET" >/dev/null 2>&1; then
            docker network create --subnet "$HUB_NET" "$NET" >/dev/null || die "could not create the network $NET ($HUB_NET)"
        fi
        docker run -d --name "$BOX" --hostname hub --network "$NET" --ip "$HUB_IP" \
            --privileged --cgroupns private --tmpfs /run --tmpfs /run/lock --tmpfs /tmp \
            --stop-signal SIGRTMIN+3 --restart unless-stopped \
            -p "$PUBLISH_IP:$HUB_PORT:$HUB_PORT" -p "$PUBLISH_IP:$ENROLL_PORT:$ENROLL_PORT" \
            "$IMAGE:$UBUNTU_TAG" >/dev/null || die "the box did not start"
        echo "the box $BOX is started at $HUB_IP" ;;
    running) echo "the box $BOX is running: kept" ;;
    *)
        docker start "$BOX" >/dev/null || die "the box $BOX ($BOX_WAS) did not start"
        echo "the box $BOX was $BOX_WAS: started" ;;
esac
wait_ok 60 box_booted || die "systemd in the box did not come up: docker exec $BOX journalctl -b --no-pager -n 40"

# ---- 5. the hub --------------------------------------------------------------------------------------------------------
say "Step 5: the hub"
# a box that was just started: an installed hub gets a minute to come up before it is taken for missing
if hubx test -x /usr/local/sbin/edr-hub && wait_ok 60 hub_healthy >/dev/null 2>&1; then
    echo "the hub in the box is installed and healthy: kept"
else
    # The hash is made here, from the file that is copied: one that travelled beside the tarball proves nothing
    HUB_NAME=$(basename "$HUB_TB")
    HUB_SUM=$(sha256sum < "$HUB_TB" | cut -c1-64)
    hubx mkdir -p "$BOX_DIST"
    docker cp "$HUB_TB" "$BOX:$BOX_DIST/$HUB_NAME" >/dev/null
    docker exec -i "$BOX" bash -s -- "$HUB_NAME" "$HUB_SUM" "$MAX_DB" <<'BOX' || die "the hub install failed (the output is above)"
set -euo pipefail
cd /root/edr-dist
echo "$2  $1" | sha256sum -c --quiet
rm -rf hub-tree
mkdir hub-tree
tar -xzf "$1" -C hub-tree
cd hub-tree/edr-hub-*/
./install.sh --yes --max-db-size "$3"
BOX
    wait_ok 90 hub_healthy || die "edr-hub health fails in the box"
fi
wait_ok 30 hub_answers || die "the hub does not answer on $PUBLISH_IP:$HUB_PORT from this machine"
echo "the hub answers on $PUBLISH_IP:$HUB_PORT from this machine"

if [[ $HUB_ONLY -eq 1 ]]; then
    say "Done (--hub-only)"
    echo "  docker exec $BOX edr-hub status"
    echo "  remove:  docker rm -f $BOX && docker network rm $NET"
    exit 0
fi

# ---- 6. the client -----------------------------------------------------------------------------------------------------
say "Step 6: the client on this machine"
if client_installed; then
    echo "the client is installed and edr-agent runs: kept (sudo edr-uninstall removes it)"
else
    FLAGS=()
    if [[ $CLIENT_FLAGS_GIVEN -eq 1 ]]; then FLAGS=("${CLIENT_FLAGS[@]}"); else FLAGS=(--no-dns-lockdown --observe-only); fi
    has_flag --droplet-id || FLAGS+=(--droplet-id "local-$NAME")
    if ! has_flag --no-web && ! command -v nginx >/dev/null 2>&1 && [[ ! -x /usr/sbin/nginx ]]; then
        echo "no nginx on this machine: adding --no-web"
        FLAGS+=(--no-web)
    fi
    TREE=$REPO/dist/local/client-tree
    rm -rf "$TREE"
    mkdir -p "$TREE"
    tar -xzf "$CLIENT_TB" -C "$TREE"
    CLIENT_DIR=$(dirname "$(find "$TREE" -mindepth 2 -maxdepth 2 -name install.sh | head -n 1)")
    [[ -x $CLIENT_DIR/install.sh ]] || die "the client tarball holds no install.sh"
    cat <<NOTE

The client installer runs now with: ${FLAGS[*]}
OPEN A SECOND TERMINAL NOW. When this one prints "The install is in place", run there, within 600 s:

    sudo /usr/local/lib/edr-agent/install.sh --confirm

Without it the installer undoes everything it did (exit 4).

NOTE
    rc=0
    (cd "$CLIENT_DIR" && sudo ./install.sh "${FLAGS[@]}") || rc=$?
    case $rc in
        0) ;;
        3) refuse "the client installer refused (its reasons are above); the hub box is left running" ;;
        4) die "the client install was rolled back; the hub box is left running" ;;
        *) die "the client installer failed (exit $rc); the hub box is left running" ;;
    esac
fi

# ---- 7. enroll ---------------------------------------------------------------------------------------------------------
say "Step 7: enroll"
if client_enrolled; then
    echo "this machine is already enrolled: kept"
else
    # the hub refuses a new token while one for the same name is pending: one left by an earlier run is revoked first
    for id in $(hubx edr-hub token list --json | python3 -I -c "$PENDING_TOKEN_PY" "$NAME"); do
        hubx edr-hub token revoke "$id" >/dev/null && echo "revoked the pending token $id left by an earlier run"
    done
    # The token goes from the box to a root-only file through two pipes: it is never an argument
    TOKEN_PY='import json, sys; print(json.load(sys.stdin)["tokens"][0]["token"])'
    # After `edr-uninstall` and a second run the hub still holds this machine as a retired host, and refuses a new
    # host of that name: the token is then made for that host, which enrolls it again under the same name
    TOKEN_FOR=(--name "$NAME")
    if hubx edr-hub host "$NAME" show >/dev/null 2>&1; then
        echo "the hub already holds a host named $NAME (an earlier install of this machine): it is enrolled again"
        TOKEN_FOR=(--for "$NAME")
    fi
    if ! hubx edr-hub token create "${TOKEN_FOR[@]}" --ttl 1h --json | python3 -I -c "$TOKEN_PY" |
            sudo sh -c 'umask 077; cat > "$1"' _ "$TOKEN_FILE"; then
        sudo rm -f "$TOKEN_FILE"
        die "the hub made no token for $NAME (see the hub's reason above; its hosts: docker exec $BOX edr-hub host list --all)"
    fi
    rc=0
    sudo edr-agent enroll --hub "$HUB_IP:$HUB_PORT" --token-file "$TOKEN_FILE" || rc=$?
    sudo rm -f "$TOKEN_FILE"
    [[ $rc -eq 0 ]] || die "edr-agent enroll failed (exit $rc); the client runs in local mode"
fi

# ---- 8. checks ---------------------------------------------------------------------------------------------------------
say "Step 8: checks"
if wait_ok 150 host_is_active; then
    echo "PASS  the hub shows $NAME as active"
else
    echo "FAIL  the hub shows $NAME as $(host_state 2>/dev/null || echo unknown) after 150 s: sudo edr-agent status"
    FAILED=1
fi
rc=0
sudo edr-check || rc=$?
if [[ $rc -le 1 ]]; then echo "PASS  edr-check exits $rc"; else echo "FAIL  edr-check exits $rc"; FAILED=1; fi
echo
hubx edr-hub status || true

cat <<DONE

Day to day:
  sudo edr-check                                         the client's health
  sudo edr-agent status                                  the agent, its spool and its hub
  docker exec $BOX edr-hub status                      the hub
  docker exec $BOX edr-hub events --host $NAME --since 1h
  docker exec $BOX edr-hub incidents --open
  $0 --ui      the hub's dashboard in a browser on this machine

Remove everything:
  sudo edr-uninstall --plan && sudo edr-uninstall --yes
  docker rm -f $BOX && docker network rm $NET
  sudo nmcli connection delete $IFACE     (or: sudo ip link delete $IFACE)
DONE
[[ ${FAILED:-0} -eq 0 ]] || exit 2
exit 0
