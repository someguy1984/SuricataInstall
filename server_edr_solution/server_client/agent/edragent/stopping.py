"""Is the system shutting down? The first thing the unit's stop hook (`edr-agent shutdown-notice`) asks.

Kept apart from cli and imported by edr-agent.py before the rest of the package: the hook runs in the agent's cgroup,
whose CPUQuota=10% it shares with the running agent, and the package's imports alone took it past TimeoutStopSec on a
plain restart (client PLAN section 4.5, Shutdown notice). Only the standard library is imported here.
"""
import subprocess

_SHUTDOWN_TARGETS = ("reboot.target", "poweroff.target", "halt.target", "shutdown.target", "kexec.target")


def system_stopping(runner=subprocess.run):
    """True when the system is shutting down or a reboot job is queued, so a plain restart is not announced."""
    env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C"}
    try:
        p = runner(["systemctl", "is-system-running"], capture_output=True, text=True, timeout=2, check=False, env=env)
        if (p.stdout or "").strip() == "stopping":
            return True
        p = runner(["systemctl", "list-jobs", "--no-legend", "--no-pager"], capture_output=True, text=True, timeout=2,
                   check=False, env=env)
        for line in (p.stdout or "").splitlines():
            if any(t in line for t in _SHUTDOWN_TARGETS):
                return True
    except (OSError, subprocess.SubprocessError):
        return False
    return False
