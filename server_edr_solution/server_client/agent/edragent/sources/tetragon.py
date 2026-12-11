"""Tetragon's event log: policy hits and fileless execs become tetragon.<policy> events.

detail() is copied unchanged from watch/files/tetragon-notify.py (a desktop script with a hyphenated name:
it is copied, never imported, and the original stays as it is). describe() is split from the original:
process_exec is labelled by its event type and called fileless only when the binary's inode has no links;
other event types are handled. The notify script's dedup and burst limiter are not used here: the event
stream is collapsed only by the pipeline (client PLAN section 4.5, Processing 4).

The policies in ALWAYS are never dropped, but the system's own routine trips them all day: sudo, an ssh login,
cron, systemd starting a unit, the kit's helpers. expected_caller() names those, and such a hit is rated LOW and
carries details.expected: it stays in the record and stops being an alarm (the hub rates a privilege-escalation
of MEDIUM or above as CRITICAL, and keeps a LOW).
"""
import json
import os
import re

from .. import event as ev
from .. import tail
from .base import Source

# Policies that are never dropped by an ignore pattern: killers, web policies, tampering.
ALWAYS = {"nginx-exec", "sctp-socket", "web-exec", "web-write-code", "web-connect", "env-read", "fork-watch", "edr-canary",
          "tetragon-tamper", "stack-tamper", "privilege-escalation", "kernel-tampering", "setuid-files",
          "fileless-exec"}

# Rating when a policy has no special rule. Killing policies are CRITICAL once the kill happened.
POLICY_SEV = {
    "nginx-exec": "HIGH", "sctp-socket": "HIGH", "web-exec": "HIGH", "web-write-code": "HIGH",
    "web-connect": "MEDIUM", "env-read": "MEDIUM", "fork-watch": "HIGH", "edr-canary": "INFO",
    "privilege-escalation": "HIGH", "setuid-files": "HIGH", "kernel-tampering": "HIGH",
    "tetragon-tamper": "HIGH", "stack-tamper": "HIGH", "sensitive-files": "HIGH", "persistence": "HIGH",
    "suspicious-exec": "HIGH", "boot-config": "MEDIUM", "monitor-kernel-modules": "MEDIUM",
    "tcp-listen": "LOW", "log-tamper": "HIGH", "link-sensitive": "HIGH", "fileless-exec": "HIGH",
}
KILLERS = {"nginx-exec", "sctp-socket", "web-exec"}
# A module carrying one of these did not come with the kernel: its load is HIGH, not the MEDIUM of an ordinary one.
# (Tetragon 1.7.1 never fills in signature_ok on these kernels, so the taint flags are what there is to go by.)
MODULE_TAINTS = {"TAINT_OUT_OF_TREE_MODULE", "TAINT_UNSIGNED_MODULE", "TAINT_FORCED_MODULE"}

# Routine noise from the system itself (cron and package runs). Never applied to the policies in ALWAYS or to
# a fileless binary.
BUILTIN_IGNORE = [
    r" <- /usr/sbin/cron$",
    r" <- /usr/lib/apt/",
    r" <- /usr/bin/(dpkg|apt|apt-get|unattended-upgrade)$",
]
APT_PARENTS = ("/usr/bin/dpkg", "/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/unattended-upgrade",
               "/usr/sbin/needrestart", "/usr/bin/needrestart", "/usr/lib/apt/", "/usr/bin/aptitude")
_HELPER_ARGS = re.compile(r"^-I /usr/local/lib/edr-agent/edr-[a-z-]+( .*)?\Z")
_HELPER_PYTHON = re.compile(r"^/usr/bin/python3(\.\d+)?\Z")
_SYSTEMD = ("/usr/lib/systemd/systemd", "/lib/systemd/systemd", "/sbin/init", "/usr/sbin/init")
# systemd starts every unit through its executor, which it runs from a descriptor it holds: Tetragon shows that
# as /proc/self/fd/N, and as the parent of whatever the unit runs. Told from any other program run that way by
# its arguments, and it counts only with systemd (or another executor) above it.
_EXECUTOR = re.compile(r"^(/proc/self/fd/\d+|/usr/lib/systemd/systemd-executor)\Z")
_EXECUTOR_ARGS = re.compile(r"^--deserialize \d+( |\Z)")

# ---- expected callers (see expected_caller) ----------------------------------------------------------
_UID_CALLS = ("__sys_setuid", "__sys_setreuid", "__sys_setresuid")
_SUDO = ("/usr/bin/sudo", "/usr/lib/cargo/bin/sudo")          # the second is sudo-rs by its real path
_SSHD = ("/usr/sbin/sshd", "/usr/lib/openssh/sshd-session", "/usr/lib/openssh/sshd-auth")
_SSHD_GENERATOR = "/usr/lib/systemd/system-generators/sshd-socket-generator"
_CRON = ("/usr/sbin/cron",)
_JOURNALCTL = ("/usr/bin/journalctl", "/bin/journalctl")
_VACUUM = re.compile(r"(^|\s)--vacuum-(size|time|files)\b")
_LOGROTATE = "/usr/sbin/logrotate"
_DISKGUARD_ARGS = "-I /usr/local/lib/edr-agent/edr-diskguard"
_DISKGUARD_LOGROTATE = "-s /var/lib/edr-diskguard/logrotate.state "
_SYSTEM_LOGROTATE_ARGS = "/etc/logrotate.conf"                # logrotate.service's ExecStart
_LOGROTATE_CALLS = _UID_CALLS + ("security_task_fix_setuid",)
# The daily rule update (files/edr-rules-update, run as root by edr-rules-update.service): the script, the tools it
# runs, and the `suricata -T` it runs on the candidate through systemd-run. Every path they touch must be the rules
# directory or a candidate directory, the only places the script writes.
_RULES_UPDATE = "/usr/local/lib/edr-agent/files/edr-rules-update"
_RULES_UPDATE_ARGS = re.compile(r"^/usr/local/lib/edr-agent/files/edr-rules-update (guard|run|apply)\Z")
_RULES_UPDATE_TOOLS = ("/usr/bin/suricata-update", "/usr/bin/cp", "/usr/bin/install", "/usr/bin/mv", "/usr/bin/sort",
                       "/usr/bin/rm", "/usr/bin/chmod", "/usr/bin/chgrp", "/usr/bin/mkdir", "/usr/bin/mktemp",
                       "/usr/bin/grep", "/usr/bin/cat")
_RULES_CANDIDATE = r"/var/lib/suricata/rules\.candidate\.[A-Za-z0-9]{6}"
_RULES_UPDATE_PATH = re.compile(r"^/var/lib/suricata/(rules|rules\.candidate\.[A-Za-z0-9]{6})(/.*)?\Z")
_RULES_TEST_ARGS = re.compile(r"^-T -c (%s)/suricata\.yaml -S \1/suricata\.rules -l \1/log --set unix-command\.enabled=no\Z"
                              % _RULES_CANDIDATE)
# The desktop login: gdm (gdm3 on Debian and Ubuntu) runs a session worker per login, as root, which authenticates
# (reads /etc/shadow) and switches to the user it starts the session for.
_GDM = ("/usr/sbin/gdm3", "/usr/sbin/gdm")
_GDM_WORKER = "/usr/libexec/gdm-session-worker"
# fusermount3 is setuid root: the user's document portal and gvfs run it to mount and unmount their FUSE file
# systems under /run/user/<their uid>, and with auto_unmount it forks a copy of itself that waits to unmount.
_FUSERMOUNT = "/usr/bin/fusermount3"
_FUSE_CLIENTS = ("/usr/libexec/xdg-document-portal", "/usr/libexec/gvfsd-fuse")
_FUSE_ARGS = re.compile(r"^(-o [A-Za-z0-9_=,.-]+|--unmount --quiet --lazy) -- /run/user/([1-9]\d{0,9})/(doc|gvfs)\Z")
_FUSE_CALLS = _UID_CALLS + ("__sys_setfsuid",)
_GREETER_UIDS = range(60578, 60706)                           # systemd's dynamic greeter users (gdm's login screen)
_WEB_BINARY = re.compile(r"nginx|php-fpm|php\d")               # as the hub's in_web_tree: never expected
_LOGIN_UIDS = range(1000, 60000)                              # accounts of people; a system account has no use for sudo
_COMPILED_VIEW = re.compile(r"^([0-9a-f]{32}|[0-9a-f]{40})\.php\Z")
_KPROBE_LIKE = ("process_kprobe", "process_tracepoint", "process_uprobe", "process_lsm")


def detail(args):
    """The interesting part of a kprobe's arguments: paths, names and addresses."""
    out = []
    for arg in args or []:
        for key, val in arg.items():
            if key == "label":
                continue
            if isinstance(val, dict):
                if "path" in val:
                    val = val["path"]
                elif "saddr" in val or "daddr" in val:
                    val = f'{val.get("saddr", "")}:{val.get("sport", "")}'
                elif "name" in val:
                    val = val["name"]
                else:
                    # eBPF and perf arguments: the function a kprobe is put on, a map's or program's name, else its type
                    val = next((val[k] for k in ("KprobeFunc", "MapName", "ProgName", "MapType", "ProgType") if val.get(k)), None)
                    if val is None:
                        continue
            elif key in ("int_arg", "uint_arg", "size_arg", "long_arg") and "label" not in arg:
                continue  # access masks and the like: no use to a reader
            text = " ".join(str(val).split())
            if text:
                out.append(f'{arg["label"]}={text}' if "label" in arg else text)
    return " ".join(out)


def _inode_links(proc):
    """Link count of the exec'd file, or None when Tetragon did not say. Protobuf JSON drops a zero, so an
    inode object with no `links` key is a count of 0."""
    props = proc.get("binary_properties") if isinstance(proc, dict) else None
    inode = ((props or {}).get("file") or {}).get("inode") if isinstance(props, dict) else None
    if not isinstance(inode, dict):
        return None
    links = inode.get("links", 0)
    try:
        return int(links)
    except (TypeError, ValueError):
        return None


def describe(event):
    """(summary line, title, body, policy, binary) for one event, or None if it isn't one we report."""
    if not isinstance(event, dict):
        return None
    kind = next((k for k in _KPROBE_LIKE if k in event), None)
    if kind:
        k = event[kind]
        if not isinstance(k, dict):
            return None
        policy = k.get("policy_name", "?")
        function = k.get("function_name") or k.get("symbol") or k.get("event") or "?"
        what = k.get("message") or f"{policy}: {function}"
        extra = detail(k.get("args"))
    elif "process_exec" in event:
        k = event["process_exec"]
        if not isinstance(k, dict):
            return None
        proc0 = k.get("process") if isinstance(k.get("process"), dict) else {}
        # Labelled by the event type. Fileless only when the file behind it has no links left.
        if _inode_links(proc0) == 0:
            policy, function = "fileless-exec", "exec"
            what = "Program executed with no file behind it (no links left)"
        else:
            policy, function = "exec", "exec"
            what = "Program executed"
        extra = " ".join(str(proc0.get("arguments", "")).split())
    else:
        return None
    proc = k.get("process") if isinstance(k.get("process"), dict) else {}
    parent = k.get("parent") if isinstance(k.get("parent"), dict) else {}
    binary = proc.get("binary", "?")
    summary = " ".join(str(x) for x in (policy, function, binary, extra) if x)
    if parent.get("binary"):
        summary += f' <- {parent["binary"]}'
    body = [f'{binary} (pid {proc.get("pid", "?")}, uid {proc.get("uid", "?")})']
    if extra:
        body.append(extra[:300])
    if parent.get("binary"):
        body.append(f'started by {parent["binary"]} {" ".join(str(parent.get("arguments", "")).split())}'[:200])
    body.append(f"journalctl -t tetragon-alerts | grep {policy}")
    return summary, f"Tetragon: {what}", "\n".join(body), policy, binary


def load_ignores(path):
    patterns = []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f.read(65536).splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    patterns.append(re.compile(line))
                except re.error:
                    pass
    except OSError:
        pass
    return patterns


def _from_systemd(parent, parent_args=""):
    """systemd is the parent: itself, or its executor (the binary and its arguments, both)."""
    return parent in _SYSTEMD or _is_executor(parent, parent_args)


def _is_executor(binary, args):
    return bool(_EXECUTOR.match(str(binary)) and _EXECUTOR_ARGS.match(" ".join(str(args).split())))


def is_kit_helper(binary, args, uid, parent, parent_args=""):
    """The kit's own root helpers read .env as text and cannot be excluded by path in a policy (they run as
    `python3 -I /usr/local/lib/edr-agent/edr-NAME`). All four must hold, so a web user cannot hide behind the same
    argument string: python3, those arguments, uid 0 (protobuf JSON drops a zero, so a missing uid is 0) and systemd
    as the parent (or its executor, which is what Tetragon names as the parent where systemd has one)."""
    return bool(_HELPER_PYTHON.match(str(binary)) and _HELPER_ARGS.match(" ".join(str(args).split())) and
                (uid if uid is not None else 0) == 0 and _from_systemd(parent, parent_args))


def _id(d, key):
    """A uid from a process or its credentials. Protobuf JSON drops a zero, so a missing one is 0; anything that
    is not a number is None."""
    v = d.get(key, 0)
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _real_uid(proc):
    """The real uid the process was started with, or None when Tetragon sent no credentials (the kit turns
    enable-process-cred on). Under sudo this is who called it: its effective uid is 0 from the start."""
    cred = proc.get("process_credentials")
    return _id(cred, "uid") if isinstance(cred, dict) else None


def _started_as_root(proc):
    """Every uid of the process was 0 when it was started: it has nothing to gain from a switch to uid 0."""
    cred = proc.get("process_credentials")
    return isinstance(cred, dict) and _id(proc, "uid") == 0 and all(_id(cred, k) == 0 for k in ("uid", "euid", "suid", "fsuid"))


def _read_only(kargs):
    """The access asked of a file was a read: the mask is there and has no MAY_WRITE (2) in it."""
    for arg in kargs or []:
        if isinstance(arg, dict) and "int_arg" in arg:
            mask = arg["int_arg"]
            return isinstance(mask, int) and not isinstance(mask, bool) and mask > 0 and not mask & 2
    return False


def expected_caller(policy, function, proc, parent, kargs, web_uids=()):
    """Which routine caller is behind a hit of an always-reported policy, or None: such a hit is rated LOW.

    Every entry asks for the program, what started it and what it was started as; none goes by the program's
    name alone. Nothing is expected from a web server's tree, a web user, or a binary with no file behind it.
      sudo        sudo and the children it forks (the PAM password helper, then the command), called by root or
                  by a person's account. The journal source reports the same use as auth.sudo.
      sshd        an ssh login: sshd's own processes switching uid and reading /etc/shadow; the generator
                  systemd runs to read sshd_config. The journal source reports the login as ssh.login.
      cron        cron starting a job of root's.
      systemd     systemd's executor starting a unit as root, and its PAM check for a user session.
      root-fsuid  a program started as root setting its filesystem uid to 0, which it already is: every
                  terminal program does this through ncurses (bash, less, htop).
      journalctl  journalctl being started. A --vacuum is reported from its exec event (to_events).
      kit-helper  the kit's root helpers reading the files they report on and writing the kit's own files, and
                  the logrotate that edr-diskguard runs coming back from the log owner's uid.
      logrotate   the system's daily logrotate (logrotate.service) coming back to root after rotating a log
                  as its owner (a `su` line), and the copy of itself it forks to do so.
      rules-update  the daily rule update writing the rules and its candidate directories (edr-rules-update).
      gdm         gdm's session worker, started as root by gdm, switching to the user it logs in and reading
                  /etc/shadow to check their password.
      fuse-mount  fusermount3 (setuid root) mounting or unmounting /run/user/<uid>/doc or gvfs for that user:
                  run by the user's own document portal or gvfs, or the copy it forks to unmount later. The
                  user is a person's account or the login screen's greeter.
    """
    binary, pbin = str(proc.get("binary", "")), str(parent.get("binary", ""))
    args = " ".join(str(proc.get("arguments", "")).split())
    pargs = " ".join(str(parent.get("arguments", "")).split())
    if _fileless_path(binary) or _WEB_BINARY.search(binary) or _WEB_BINARY.search(pbin):
        return None
    real = _real_uid(proc)
    if real is None or real in web_uids or _id(proc, "uid") in web_uids:
        return None
    root = _started_as_root(proc)
    helper = root and is_kit_helper(binary, args, 0, pbin, pargs)
    if policy == "privilege-escalation":
        if binary in _SUDO and function in _UID_CALLS and (real == 0 or real in _LOGIN_UIDS):
            return "sudo"
        if function in _FUSE_CALLS and _fuse_mount(binary, args, real, pbin, pargs, parent, web_uids):
            return "fuse-mount"
        if not root:
            return None
        if function in _UID_CALLS and _gdm_worker(binary, args, pbin, pargs, parent):
            return "gdm"
        if binary in _SSHD and pbin in _SSHD:
            return "sshd"
        if binary in _CRON and pbin in _CRON and function in _UID_CALLS:
            return "cron"
        if _is_executor(binary, args) and _from_systemd(pbin, pargs):
            return "systemd"
        if (function == "security_task_fix_setuid" and binary == _LOGROTATE and args.startswith(_DISKGUARD_LOGROTATE)
                and _HELPER_PYTHON.match(pbin) and pargs == _DISKGUARD_ARGS):
            return "kit-helper"
        if (function in _LOGROTATE_CALLS and binary == _LOGROTATE and args == _SYSTEM_LOGROTATE_ARGS
                and (_from_systemd(pbin, pargs) or (pbin == _LOGROTATE and pargs == _SYSTEM_LOGROTATE_ARGS))):
            return "logrotate"
        if function == "__sys_setfsuid":
            return "root-fsuid"
    elif policy == "sensitive-files":
        if not root or not _read_only(kargs):
            return None
        path = _first_path(kargs)
        if binary in _SSHD and pbin in _SSHD and path == "/etc/shadow":
            return "sshd"
        if binary == _SSHD_GENERATOR and pbin in _SYSTEMD and path.startswith("/etc/ssh/sshd_config"):
            return "sshd"
        if _is_executor(binary, args) and _from_systemd(pbin, pargs) and path == "/etc/shadow":
            return "systemd"
        if path == "/etc/shadow" and _gdm_worker(binary, args, pbin, pargs, parent):
            return "gdm"
        if helper:
            return "kit-helper"
    elif policy == "stack-tamper":
        if function == "security_bprm_check":
            return "journalctl" if _first_path(kargs) in _JOURNALCTL else None
        if helper:
            return "kit-helper"
        if root and _rules_update(binary, args, pbin, pargs) and _only_rules_paths(kargs):
            return "rules-update"
    return None


def _gdm_worker(binary, args, pbin, pargs, parent):
    """gdm's session worker (no arguments), started as root by gdm or forked by a worker; the process itself was
    started as root (the caller checks)."""
    return (binary == _GDM_WORKER and args == "" and _started_as_root(parent)
            and (pbin in _GDM or (pbin == _GDM_WORKER and pargs == "")))


def _fuse_mount(binary, args, real, pbin, pargs, parent, web_uids):
    """fusermount3 mounting or unmounting /run/user/<uid>/doc or gvfs for that uid, a person's or the greeter's.
    Tetragon gives fusermount3's starting real uid as that user's or, at times, as 0. Its parent is that user's
    document portal or gvfs (started as that user), or the copy of fusermount3 with the same arguments."""
    m = _FUSE_ARGS.match(args) if binary == _FUSERMOUNT else None
    if not m:
        return False
    owner = int(m.group(2))
    if not (owner in _LOGIN_UIDS or owner in _GREETER_UIDS) or owner in web_uids or real not in (0, owner):
        return False
    if pbin in _FUSE_CLIENTS:
        cred = parent.get("process_credentials")
        return (isinstance(cred, dict) and _id(parent, "uid") == owner
                and all(_id(cred, k) == owner for k in ("uid", "euid", "suid", "fsuid")))
    return pbin == _FUSERMOUNT and pargs == args


def _rules_update(binary, args, pbin, pargs):
    """The rule update's script under systemd, a tool the script runs, or the candidate test systemd-run starts."""
    if binary == _RULES_UPDATE:
        return bool(_RULES_UPDATE_ARGS.match(args)) and _from_systemd(pbin, pargs)
    if binary in _RULES_UPDATE_TOOLS:
        return pbin == _RULES_UPDATE and bool(_RULES_UPDATE_ARGS.match(pargs))
    return binary == "/usr/bin/suricata" and bool(_RULES_TEST_ARGS.match(args)) and _from_systemd(pbin, pargs)


def _only_rules_paths(kargs):
    """Every path in the hit is the rules directory or a candidate directory, and there is at least one."""
    paths = [val["path"] for arg in kargs or [] if isinstance(arg, dict)
             for val in arg.values() if isinstance(val, dict) and isinstance(val.get("path"), str)]
    return bool(paths) and all(_RULES_UPDATE_PATH.match(p) and ".." not in p.split("/") for p in paths)


def _fileless_path(binary):
    return isinstance(binary, str) and (binary.startswith("/memfd:") or binary.endswith(" (deleted)"))


def _apt_run(k):
    parent = (k.get("parent") or {}).get("binary", "") if isinstance(k.get("parent"), dict) else ""
    chain = [parent]
    for a in k.get("ancestors") or []:
        if isinstance(a, dict):
            chain.append(a.get("binary", ""))
    return any(b and b.startswith(APT_PARENTS) for b in chain)


def _first_path(args):
    for arg in args or []:
        if not isinstance(arg, dict):
            continue
        for key, val in arg.items():
            if isinstance(val, dict) and isinstance(val.get("path"), str):
                return val["path"]
    return ""


def _module_taints(args):
    """The taint flags of the module in a do_init_module hit that say it is not the kernel's own, sorted."""
    found = set()
    for arg in args or []:
        mod = arg.get("module_arg") if isinstance(arg, dict) else None
        tainted = mod.get("tainted") if isinstance(mod, dict) else None
        if isinstance(tainted, list):
            found.update(t for t in tainted if isinstance(t, str) and t in MODULE_TAINTS)
    return sorted(found)


def _sock(args):
    for arg in args or []:
        if isinstance(arg, dict) and isinstance(arg.get("sock_arg"), dict):
            return arg["sock_arg"]
    return None


def _port(value):
    try:
        port = int(value)
    except (TypeError, ValueError):
        return None
    return port if 0 <= port <= 65535 else None


class TetragonSource(Source):
    name = "tetragon"

    def __init__(self, ctx, first_start="end", path=None):
        super().__init__(ctx)
        paths = ctx.paths
        self.path = path or paths.tetragon_log
        self.reader = tail.Tailer(self.path, "tetragon", paths.cursors_dir, first_start=first_start, clock=ctx.clock)
        self.ignores = [re.compile(p) for p in BUILTIN_IGNORE] + load_ignores(paths.tetragon_ignore)
        self.bad_json = 0
        self.last_ratelimit_event = 0.0
        self._cg_state = None            # (present, inode) of the tetragon unit's cgroup
        self._cg_checked = 0.0
        self._cg_seen = False            # the unit was seen running at least once since the agent started

    def on_notice(self, n, label):
        kind = n.get("type")
        if kind == "unreadable":
            return [ev.make_event("health.tetragon_unreadable", "agent", "HIGH",
                                  "the Tetragon log cannot be read (%s)" % n.get("reason", ""),
                                  details={"log": self.path, "reason": n.get("reason", "")})]
        if kind == "rotated":
            return [ev.make_event("health.blind_window", "agent", "LOW", "the Tetragon log was rotated",
                                  details={"log": "tetragon", "reason": "inode_changed", "gap": False})]
        if kind == "gap":
            return super().on_notice(n, label) + [
                ev.make_event("health.blind_window", "agent", "MEDIUM", "Tetragon events were not read for a while",
                              details={"log": "tetragon", "reason": n.get("reason", ""), "gap": True})]
        return super().on_notice(n, label)

    def poll(self, now):
        events = []
        for line in self.reader.poll():
            events.extend(self.parse_line(line, now))
        return self.notice_events() + self.restart_events(now) + events

    def restart_events(self, now):
        """A Tetragon restart, seen without running anything: its unit's cgroup disappears and comes back, or is a new
        directory (a restart quicker than the poll). Events in between were not seen: a blind window."""
        if now - self._cg_checked < 2.0:
            return []
        self._cg_checked = now
        path = os.path.join(self.ctx.paths.cgroup_system_slice(), "tetragon.service")
        try:
            state = (True, os.stat(path).st_ino)
        except OSError:
            state = (False, None)
        prev, self._cg_state = self._cg_state, state
        if state[0]:
            seen, self._cg_seen = self._cg_seen, True
        else:
            seen = self._cg_seen
        if prev is None or prev == state or not state[0] or not seen:
            return []
        if prev[0] and prev[1] == state[1]:
            return []
        return [ev.make_event("health.blind_window", "agent", "MEDIUM", "Tetragon was restarted: events in between were not seen",
                              details={"log": "tetragon", "reason": "restarted", "gap": True})]

    def parse_line(self, line, now=None):
        try:
            obj = json.loads(line)
        except ValueError:
            self.bad_json += 1
            return []
        if not isinstance(obj, dict):
            self.bad_json += 1
            return []
        try:
            return self.to_events(obj, now)
        except (KeyError, TypeError, ValueError, AttributeError):
            self.bad_json += 1
            return []

    def to_events(self, obj, now=None):
        if "rate_limit_info" in obj:
            return self._ratelimit(obj, now)
        described = describe(obj)
        if described is None:
            return []
        summary, title, body, policy, binary = described
        kind_key = next((k for k in _KPROBE_LIKE + ("process_exec",) if k in obj), None)
        k = obj[kind_key]
        proc = k.get("process") if isinstance(k.get("process"), dict) else {}
        parent = k.get("parent") if isinstance(k.get("parent"), dict) else {}
        ts_ms = ev.parse_ts(obj.get("time"))
        details = {"policy": policy, "function": k.get("function_name") or kind_key}
        action = str(k.get("action", "") or "")
        killed = "SIGKILL" in action
        fileless = _fileless_path(binary) or policy == "fileless-exec"
        if kind_key == "process_exec":
            if not fileless:
                # every other exec is the denylist's and the policies' business
                return self._journal_vacuum(proc, parent, ts_ms)
            if _apt_run(k):
                return []                    # a package upgrade replaced the file under a running program
            policy = "fileless-exec"
            sev = "HIGH"
        else:
            sev = POLICY_SEV.get(policy, "MEDIUM")
            if killed and policy in KILLERS:
                sev = "CRITICAL"
            if fileless and ev.sev_rank(sev) < 3 and not _apt_run(k):
                sev = "HIGH"
        if killed:
            details["killed"] = True
            summary += " (killed)"
        if fileless:
            details["fileless"] = True
        args_text = " ".join(str(proc.get("arguments", "")).split())
        path = _first_path(k.get("args"))
        if path:
            details["path"] = path
        if kind_key != "process_exec":
            detail_text = detail(k.get("args"))
            if detail_text:
                details["detail"] = detail_text
            if k.get("message"):
                details["message"] = str(k["message"])
        if policy == "env-read" and is_kit_helper(binary, args_text, proc.get("uid"), parent.get("binary", ""),
                                                  parent.get("arguments", "")):
            return []
        sev = self._policy_specific(policy, sev, binary, path)
        if kind_key != "process_exec" and not killed and not fileless and ev.sev_rank(sev) > ev.sev_rank("LOW"):
            routine = expected_caller(policy, k.get("function_name"), proc, parent, k.get("args"), self.ctx.web_uids())
            if routine:
                sev, details["expected"] = "LOW", routine
        if policy == "monitor-kernel-modules" and k.get("function_name") == "do_init_module":
            taints = _module_taints(k.get("args"))
            if taints:
                details["tainted"] = taints
                if ev.sev_rank(sev) < ev.sev_rank("HIGH"):
                    sev = "HIGH"
        if policy not in ALWAYS and not fileless and any(p.search(summary) for p in self.ignores):
            return []
        dst_ip, dst_port = "", None
        sock = _sock(k.get("args"))
        if sock:
            dst_ip, dst_port = str(sock.get("daddr", "")), _port(sock.get("dport"))
            if sock.get("protocol"):
                details["protocol"] = str(sock["protocol"])
        uid = proc.get("uid")
        pp = {"binary": binary, "args": args_text, "parent": parent.get("binary", "")}
        if isinstance(uid, int):
            pp["uid"] = uid
        return [ev.make_event("tetragon." + policy, "tetragon", sev, summary, details=details, ts_ms=ts_ms,
                              dst_ip=dst_ip, dst_port=dst_port, proc=pp)]

    def _journal_vacuum(self, proc, parent, ts_ms):
        """The exec of journalctl with --vacuum: journal files are removed. The stack-tamper policy logs every
        start of journalctl and cannot see its arguments; the exec event has them."""
        binary = proc.get("binary", "")
        args_text = " ".join(str(proc.get("arguments", "")).split())
        if binary not in _JOURNALCTL or not _VACUUM.search(args_text):
            return []
        summary = "stack-tamper exec %s %s" % (binary, args_text)
        if parent.get("binary"):
            summary += " <- %s" % parent["binary"]
        pp = {"binary": binary, "args": args_text, "parent": parent.get("binary", "")}
        if isinstance(proc.get("uid"), int):
            pp["uid"] = proc["uid"]
        return [ev.make_event("tetragon.stack-tamper", "tetragon", "HIGH", summary, ts_ms=ts_ms, proc=pp,
                              details={"policy": "stack-tamper", "function": "process_exec",
                                       "message": "journalctl was started with --vacuum: journal files are removed"})]

    def _policy_specific(self, policy, sev, binary, path):
        if policy == "web-write-code" and path:
            m = re.search(r"/(?:storage/framework/views|bootstrap/cache)/([^/]+)\Z", path)
            if m and _COMPILED_VIEW.match(m.group(1)) and "php-fpm" in str(binary):
                return "LOW"                 # Laravel's compiled views are written by php-fpm itself
        if policy == "env-read":
            return "HIGH" if "nginx" in os.path.basename(str(binary)) else "MEDIUM"
        return sev

    def _ratelimit(self, obj, now):
        info = obj.get("rate_limit_info")
        dropped = 0
        if isinstance(info, dict):
            for key, val in info.items():
                if "dropped" in key:
                    try:
                        dropped += int(val)
                    except (TypeError, ValueError):
                        pass
        self.ctx.counters["tetragon_ratelimit"] += max(dropped, 1)
        if not self.ctx.cfg.getbool("kit", "web", True):
            return []
        return [ev.make_event("health.tetragon_ratelimit", "agent", "HIGH",
                              "Tetragon dropped events at its rate limit (%d)" % dropped,
                              details={"dropped": dropped})]
