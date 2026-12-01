# To do

## Rootkit detection: follow-ups from the VoidLink write-up

Source: <https://www.elastic.co/security-labs/threat-command/illuminating-voidlink> (a kernel module, an eBPF
helper that hides ports from `ss`, commands over ICMP echo requests).

Done on 2026-12-01: a module loaded from outside `/usr/lib/modules`, eBPF maps and kprobe perf events
(`kernel-tampering`); tainted module loads rated HIGH and the kernel's `bpf_probe_write_user` warning (server
agent); `/etc/modules`, `/usr/lib/modules-load.d` (`persistence`); `/etc/initramfs-tools`, `/usr/lib/modules`
(`boot-config`); alerts for the default echo ids (both `local.rules`).

Each item below needs a trial before it goes into a policy: load it under a test name with
`tetra tracingpolicy add`, watch the volume for a few days, then decide.

### Worth doing, needs a test first

1. **Log `init_module` (a module passed from memory).** It has no file, so the "outside `/usr/lib/modules`"
   entry cannot see it; `do_init_module` still logs the load. Hook `sys_init_module` (`syscall: true`).
   Expected to be rare: `CONFIG_MODULE_DECOMPRESS=y` on the 7.0 kernel, so kmod uses `finit_module`. Check the
   24.04 kernel's config too, and log for a week to confirm nothing ordinary calls it.

2. **Log `register_kprobe` with the symbol name.** The rootkit finds `kallsyms_lookup_name` by putting a kprobe
   on it, and hides from netstat with kretprobes on the `seq_show` functions (`register_kretprobe`). The
   function is traceable on 7.0. Arg 0 is a `struct kprobe *`; try `resolve: "symbol_name"` as a string.
   Exclude Tetragon's binaries and see what else on a normal machine registers kprobes.

3. **Log `nf_register_net_hook`.** The command channel is two netfilter hooks, at PRE_ROUTING and LOCAL_IN.
   Read `pf`, `hooknum` and `priority` from arg 1 (`struct nf_hook_ops *`) with `resolve:`. nft, iptables and
   Docker call it all the time, so the signal is who calls: insmod, modprobe or a kernel worker (the newest
   variant registers its hooks from a delayed work item three seconds after loading). Not tested: how
   Tetragon 1.7.1 attributes an event raised in a kernel thread.

4. **Detect "give root" (credentials patched in the kernel).** The rootkit sets a chosen process's uids to 0
   with no setuid call, so `privilege-escalation` never fires. Process credentials are already in exec events
   (`enable-process-cred`). Rule to try: an exec with euid 0 whose parent's uid was not 0 and whose binary is
   not setuid. Check first that the parent's credentials are in the exec event (both installs set
   `enable-process-cred`). On the laptop this is a CEL term in `tetragon-alerts.service`; on servers a rule in
   the agent's Tetragon source.

5. **Log objects pinned under `/sys/fs/bpf`.** The eBPF helper pins its map (`/sys/fs/bpf/vl_hide_tcp`). Try
   `security_path_mknod` with a `/sys/fs/bpf` prefix and the dentry name; confirm with
   `bpftool map create /sys/fs/bpf/x ...` that the hook sees the pin. Upstream's
   `examples/policylibrary/bpf.yaml` instead logs reads and writes under `/sys/fs/bpf` with
   `security_file_permission`.

### Not Tetragon

6. **Cross-view checks** in `tetragon/check.sh` and the server's `edr-inventory`. The module hides itself
   after loading, which no hook sees, so compare views:
   - modules Tetragon logged loading since boot (and not unloading) against `/proc/modules` and `/sys/module`;
   - listeners from `ss -tln` against `/proc/net/tcp` and the `tcp-listen` entries;
   - pids from a `/proc` listing against a direct `stat` of each `/proc/<pid>`.
   These run on a kernel that may already be lying: a mismatch is a finding, a match proves nothing.

7. **Refuse unsigned modules on the servers.** The laptop does (Secure Boot, lockdown `integrity`,
   `sig_enforce` is `Y`: a test `finit_module` of an unsigned file was rejected). A droplet without Secure Boot
   does not. `module.sig_enforce=1` on the kernel command line would; it also refuses unsigned DKMS modules.
   Check what the servers boot with first.

8. **Kernel log lines about modules**, in the agent's kernel source next to the `bpf_probe_write_user` line:
   `Loading of unsigned module is rejected`, and `<name>: module verification failed: signature and/or
   required key missing - tainting kernel` (printed once a boot, for the first unsigned module).

9. **Echo requests that get no reply.** The id rules only know the default ids, and the id can be changed at
   run time. The rootkit never answers its commands while ordinary pings are answered, so an unanswered
   request to a host that otherwise replies is the sign that survives a changed id. Suricata rules cannot
   express it; it would be a pass over `flow` records for ICMP.

### Loose ends from this change

- The new `kernel-tampering` and `boot-config` hooks were loaded and exercised on kernel 7.0 only. On 24.04
  (6.8) the map hook is `security_bpf_map_alloc`: it is listed with `ignore.callNotFound`, but run the mock
  there before a release.
- Not confirmed on a kernel without lockdown: that Tetragon's start prints the `bpf_probe_write_user` warning.
  On the laptop the kernel log shows `Lockdown: tetragon: use of bpf to write user RAM is restricted`, so it
  asks for the helper. The agent drops Tetragon's own line by cgroup; watch for a false
  `kernel.bpf_write_user` after the first server restart of Tetragon.
- The laptop has no reader of the kernel log (`ips-watch` does not follow it). Lockdown refuses the helper
  here, so the warning never appears; the `Lockdown:` lines name only a task name.
- A hard link made into `/usr/lib/modules` is not logged (`boot-config` has no link hook).
- The agent changed, so its hash did: the hub flags an unknown build until the release build writes the new
  `agent-hashes.json`.
