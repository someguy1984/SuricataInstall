#!/usr/bin/python3 -I
"""edr-agent: reads the host's logs, raises local alerts and reports to the hub.

This is only the entry point. The code is in the edragent package beside this file. Run it with
`python3 -I`, which keeps the script's directory off sys.path, so the directory is added here.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))

if __name__ == "__main__" and sys.argv[1:] == ["shutdown-notice"]:
    # The unit's stop hook shares the agent's CPUQuota=10%: on a plain restart, answer before the package is imported
    # (which alone took it past TimeoutStopSec). A shutdown goes on to cli, which asks again and sends the notice.
    from edragent.stopping import system_stopping  # noqa: E402
    if not system_stopping():
        sys.exit(0)

from edragent import cli  # noqa: E402

if __name__ == "__main__":
    sys.exit(cli.main(sys.argv[1:]))
