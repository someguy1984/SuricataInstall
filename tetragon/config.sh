# Shared settings for the native install (local_install.sh, local_uninstall.sh,
# check.sh) and the Docker variant (run.sh, stop.sh). Sourced, not executed.
# shellcheck shell=bash disable=SC2034   # every variable is used by the scripts that source this

# Pinned versions. Tags can be moved to point at different content, so the
# image digests and tarball checksums below are what is actually trusted.
# When upgrading, update all of them together (see local_install.sh header).
TETRAGON_VERSION="v1.8.0"
TETRAGON_IMAGE="quay.io/cilium/tetragon:${TETRAGON_VERSION}@sha256:5ed9088a1582131d71b06c98e0d549a37a71ae63ab13aabefc7a47553c822a9d"
TETRAGON_TARBALL_SHA256_amd64="e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59"
TETRAGON_TARBALL_SHA256_arm64="f894ff7fc0fe1d7c778bee183fd6710b4b70fc3269ce06994e8637c485c1f2af"
VIEWER_IMAGE="python:3.13-alpine@sha256:7984cf56ceaddebe4fefeb75d64000b9f45d8b77b11a09b24524da6cdc3af0c8"

# Event log retention. Tetragon's default (5 x 10 MB) only held a few hours
# of history here, which also makes it easy to push evidence out by
# generating noise. 40 x 50 MB, gzip-compressed once rotated (~10:1 for this
# JSON), keeps days to weeks in a few hundred MB.
TETRAGON_LOG_MAX_SIZE_MB=50
TETRAGON_LOG_MAX_BACKUPS=40
VIEWER_PORT="${VIEWER_PORT:-8099}"

# Whose home directory the policies watch (shell start-up files, SSH keys, browser
# and credential stores): the person running the installer, unless set here or in
# the environment. Policy files say @HOME@ where that directory goes.
WATCH_USER="${WATCH_USER:-${SUDO_USER:-$(id -un)}}"

# Write ./policies into the directory $1 with @HOME@ filled in.
render_policies() {
	local dest="$1" home f
	if [[ $WATCH_USER == root ]]; then
		echo "error: can't tell whose home directory to watch when run as root without sudo;" >&2
		echo "       set WATCH_USER=<your login name>" >&2
		return 1
	fi
	home="$(getent passwd "$WATCH_USER" | cut -d: -f6)"
	if [[ -z $home || ! -d $home ]]; then
		echo "error: user '$WATCH_USER' has no home directory" >&2
		return 1
	fi
	for f in "$DIR"/policies/*.yaml; do
		sed "s|@HOME@|$home|g" "$f" >"$dest/$(basename "$f")" || return 1
	done
}

# Private rootful dockerd, completely separate from your rootless Docker
# (which lives at /run/user/$UID/docker.sock and is never touched).
DOCKERD_UNIT="tetragon-dockerd"
DOCKERD_RUN="/run/tetragon-docker"
DOCKERD_SOCK="$DOCKERD_RUN/docker.sock"
DOCKERD_DATA="/var/lib/tetragon-docker"

# Host paths shared with the Tetragon container.
TETRAGON_LOG_DIR="/var/log/tetragon"
TETRAGON_RUN_DIR="/var/run/tetragon"

# docker CLI pointed only at the private daemon (-H overrides any context).
d() { sudo docker -H "unix://$DOCKERD_SOCK" "$@"; }
