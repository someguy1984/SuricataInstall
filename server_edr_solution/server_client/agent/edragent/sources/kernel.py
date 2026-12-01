"""The kernel log: the kit's own nftables lines (edr-bigconn:, edr-dnslock:, edr-egress:), and the kernel's own
warning that a program using the bpf_probe_write_user helper is being installed.

Read from `journalctl -k -f`, or with --kernel-log FILE|FIFO from a file or FIFO (the test seam of client PLAN
section 11). Only lines that start with `edr-` count as the kit's: the kernel wrote them, so SRC= is trusted. From
the journal a record also needs _TRANSPORT=kernel, a field an unprivileged process cannot set.

The helper lets an eBPF program write into another process's memory, which is how a rootkit's eBPF part edits what
`ss` is told (VoidLink: https://www.elastic.co/security-labs/threat-command/illuminating-voidlink). The
kernel names the installing task as comm[tid]. Tetragon asks for the helper itself when it starts; a task name is
free to choose, so its line is dropped only when that tid is a thread of tetragon.service. The kernel rate-limits
the line, and prints none where lockdown refuses the helper.
"""
import os
import re
import subprocess

from .. import event as ev
from .. import tail
from .base import Source, cut_line, parse_ip

_PREFIX = re.compile(r"^(?:<\d+>)?(?:\[\s*\d+\.\d+\]\s*)?")
_LINE = re.compile(r"^(edr-(?:bigconn|dnslock|egress)): ?(.*)\Z", re.DOTALL)
_KV = re.compile(r"\b([A-Z]+)=(\S*)")
# kernel/trace/bpf_trace.c, bpf_get_probe_write_proto(); a task name is at most 15 bytes
_BPF_WRITE = re.compile(r"^(.{0,15})\[(\d{1,10})\] is installing a program with bpf_probe_write_user helper "
                        r"that may corrupt user memory!?\Z", re.DOTALL)
_METADATA = "169.254.169.254"


def parse_kernel_line(text):
    """dict(prefix, what, fields) for an edr- kernel line, or None."""
    text = cut_line(text).strip()
    text = _PREFIX.sub("", text, count=1)
    m = _LINE.match(text)
    if not m:
        return None
    prefix, rest = m.groups()
    what = ""
    if prefix == "edr-dnslock":
        first = rest.split(None, 1)[0] if rest.split() else ""
        if first in ("plain", "self", "doh"):
            what = first
        else:
            return None
    fields = {k: v for k, v in _KV.findall(rest)}
    return {"prefix": prefix, "what": what, "fields": fields}


def parse_bpf_write_line(text):
    """(comm, tid) of the kernel's bpf_probe_write_user warning, or None."""
    text = cut_line(text).strip()
    text = _PREFIX.sub("", text, count=1)
    m = _BPF_WRITE.match(text)
    return (m.group(1), int(m.group(2))) if m else None


class KernelSource(Source):
    name = "kernel"

    def __init__(self, ctx, seen, mode="journal", first_start="end", command="journalctl", popen=subprocess.Popen):
        super().__init__(ctx)
        self.seen = seen
        self.mode = mode
        if mode == "journal":
            self.reader = tail.JournalFollower("kernel", [], ctx.paths.cursors_dir, kernel=True, command=command,
                                               popen=popen, clock=ctx.clock)
        else:
            self.reader = tail.open_line_source(mode, "kernel", ctx.paths.cursors_dir, first_start=first_start, clock=ctx.clock)

    def poll(self, now):
        events = []
        for item in self.reader.poll():
            if isinstance(item, dict):
                if item.get("_TRANSPORT") != "kernel" or not isinstance(item.get("MESSAGE"), str):
                    continue
                try:
                    ts = int(item.get("__REALTIME_TIMESTAMP")) // 1000
                except (TypeError, ValueError):
                    ts = None
                events.extend(self.to_events(item["MESSAGE"], ts))
            else:
                events.extend(self.to_events(item, None))
        return self.notice_events() + events

    def to_events(self, text, ts):
        p = parse_kernel_line(text)
        if p is None:
            w = parse_bpf_write_line(text)
            return self._bpf_write(w[0], w[1], ts) if w else []
        f = p["fields"]
        src, dst = parse_ip(f.get("SRC", "")), parse_ip(f.get("DST", ""))
        proto = f.get("PROTO", "").lower() or None
        dport = int(f["DPT"]) if f.get("DPT", "").isdigit() and int(f["DPT"]) <= 65535 else None
        uid = int(f["UID"]) if f.get("UID", "").isdigit() else None
        prefix = p["prefix"]
        if prefix == "edr-bigconn":
            return [ev.make_event("edr.bigconn", "kernel", "MEDIUM",
                                  "one very large inbound connection to port %s from %s" % (dport or "?", src or "?"),
                                  details={"sport": f.get("SPT", ""), "iface": f.get("IN", "")},
                                  ts_ms=ts, src_ip=src, src_trust="tcp" if src else "none", dst_ip=dst, dst_port=dport, proto=proto)]
        if prefix == "edr-dnslock":
            sev = self._dns_sev(p["what"], uid)
            details = {"what": p["what"], "uid": uid, "user": self.ctx.user_name(uid) if uid is not None else ""}
            return [ev.make_event("edr.dnslock", "kernel", sev,
                                  "plain-DNS lock refused a %s lookup by uid %s to %s" % (p["what"], uid, dst or "?"),
                                  details=details, ts_ms=ts, dst_ip=dst, dst_port=dport, proto=proto)]
        return self._egress(uid, dst, dport, proto, ts)

    def _bpf_write(self, comm, tid, ts):
        if comm == "tetragon" and self._tetragon_thread(tid):
            return []
        return [ev.make_event("kernel.bpf_write_user", "kernel", "HIGH",
                              "an eBPF program that can write into other processes' memory was installed by %s (pid %d)"
                              % (comm or "?", tid),
                              details={"comm": comm, "pid": tid, "helper": "bpf_probe_write_user"}, ts_ms=ts)]

    def _tetragon_thread(self, tid):
        """True when tid is a thread of tetragon.service now. The cgroup is read, not /proc: the agent's unit hides
        other users' processes there (ProtectProc=invisible)."""
        path = os.path.join(self.ctx.paths.cgroup_system_slice(), "tetragon.service", "cgroup.threads")
        try:
            with open(path, encoding="ascii", errors="replace") as f:
                return str(tid) in f.read(1 << 20).split()
        except OSError:
            return False

    def _dns_sev(self, what, uid):
        web = uid is not None and uid in self.ctx.web_uids()
        if what == "doh":
            return "MEDIUM" if web else "LOW"
        if web:
            return "HIGH"
        if uid is None or uid == 0:
            return "LOW"
        return "MEDIUM"

    def _egress(self, uid, dst, dport, proto, ts):
        first = self.seen.add("egress", "%s|%s|%s" % (uid, dst, dport))
        if dst == _METADATA:
            sev, text = "MEDIUM", "a web user connected to the cloud metadata address"
        elif not first:
            return []
        else:
            sev = "INFO" if self.seen.learning() else "LOW"
            text = "first connection by uid %s to %s port %s" % (uid, dst, dport)
        details = {"uid": uid, "user": self.ctx.user_name(uid) if uid is not None else "",
                   "learning": self.seen.learning()}
        return [ev.make_event("edr.egress", "kernel", sev, text, details=details, ts_ms=ts, dst_ip=dst, dst_port=dport, proto=proto)]
