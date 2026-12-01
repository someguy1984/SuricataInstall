To apply

(cd suricata && sudo ./install.sh)
(cd controld && sudo ./install.sh)
tetragon/local_install.sh
(cd watch && sudo ./install.sh)
sudo ./status.sh
# Laptop security kit for Ubuntu: Suricata IPS, Control D DNS lockdown, Tetragon, alerting

Four kits that work on their own and are stronger together. Each has its own installer,
uninstaller and health check, and each can be re-run safely.

| Kit | Folder | What it does |
|-----|--------|--------------|
| **Suricata IPS** | `suricata/` | All IPv4/IPv6 traffic goes through Suricata 8.x inline (NFQUEUE in the mangle table, so UFW still applies afterwards). High-confidence malicious traffic is dropped, the rest alerts. |
| **Control D DNS lockdown** | `controld/` | Every DNS lookup has to go through `ctrld`: plain DNS, DoT and public DoH resolvers are refused in the firewall and dropped by Suricata; browsers' own DoH is switched off. |
| **Tetragon** | `tetragon/` | Records what processes do on the machine itself (eBPF): every exec, plus policies for credential theft, persistence, privilege escalation, kernel tampering and tampering with this setup. |
| **Alerting** | `watch/` | Tells you. A 15-minute health and activity check, and desktop notifications for Tetragon policy hits. Without it nothing here speaks up by itself. |

```
├── suricata/                  Suricata IPS            sudo ./install.sh [CIDR ...], sudo ./uninstall.sh
│   ├── check.sh               its health check        sudo ./check.sh [--config-test] [--live]
│   ├── analyse.py             report on recent logs   ./analyse.py [--minutes 5] [--json] [-v]
│   └── files/                 everything the Suricata kit installs
├── controld/                  DNS lockdown            sudo ./install.sh, ./verify.sh, sudo ./uninstall.sh
├── tetragon/                  Tetragon                ./local_install.sh, sudo ./check.sh, ./local_uninstall.sh
├── watch/                     alerting                sudo ./install.sh, sudo ./uninstall.sh
├── status.sh                  all health checks at once    sudo ./status.sh [--quiet]
├── windows_qemu/              boot a physical Windows disk under QEMU (own README)
├── server_edr_solution/       plans and Docker mock for a server EDR built from these kits (own README; client and hub not written yet)
├── Makefile, tests/           make lint, sudo make test, sudo tests/dry-run.sh <installer>, make vm-test
└── README.md
```

## Quick start

`ctrld` itself (Control D's client) is installed separately, from Control D; everything else is here.
Any order works, but if you install Tetragon after the alerting kit, re-run `watch/install.sh` so it
picks up the Tetragon notifier; this order needs no second pass:

    (cd suricata && sudo ./install.sh) # Suricata IPS
    (cd controld && sudo ./install.sh) # DNS lockdown: needs ctrld running and answering first
    tetragon/local_install.sh          # Tetragon (asks for sudo itself)
    (cd watch && sudo ./install.sh)    # alerting: last, it watches whatever is installed
    sudo ./status.sh                   # everything healthy?

Changing something later: edit the file in this repo and re-run that kit's installer. The repo is
the source of truth; files edited in place under `/etc` are overwritten (the installers say so and
keep a copy when they replace one that had local edits).

To see what an installer would do before letting it, rehearse it. It runs for real, but against
copy-on-write copies of the system directories, with service restarts only recorded:

    sudo tests/dry-run.sh suricata/install.sh   # likewise controld/install.sh, tetragon/local_install.sh, watch/install.sh

`apt` is stubbed, so the kit's prerequisites (Suricata, ctrld, Tetragon) must already be installed;
for a fresh machine use `make vm-test`.

### What an install or re-install does to your connection

Everything here is built to fail open: when a step goes wrong you are left with less protection,
not without a network. (That is about installing. Once installed there is one deliberate exception:
[when ctrld is down](#when-ctrld-is-down) there is no DNS.)

| Installer | What you may notice | If it goes wrong |
|-----------|---------------------|------------------|
| `suricata/install.sh` | Nothing. Suricata keeps inspecting while the new config is prepared and tested, then restarts once: about a minute in which traffic passes uninspected. Open connections survive. | Before the test has passed: the previous config files are put back and the running Suricata is not restarted (`home-net.extra`, the rule sources and the rebuilt ruleset are not rolled back). After: traffic passes uninspected until Suricata is back (`--queue-bypass`). If the firewall rules can't be built they are removed, which also means uninspected, not blocked. |
| `controld/install.sh` | DNS lookups fail for a few seconds while ctrld restarts, and only if its sandbox file changed. Browsers pick up their policy the next time they start. | A sandbox that ctrld doesn't come back under is replaced by the previous one automatically. If the firewall chain can't be built it is removed: DNS works, but is not locked. If ctrld still does not resolve once the sandbox is gone, the lockdown is lifted again (firewall chain, its boot unit and Suricata's DNS rules) and the installer stops. |
| `tetragon/local_install.sh` | Nothing; Tetragon only observes. Nothing is recorded for the seconds it takes to restart. | The network is not involved. |
| `watch/install.sh` | One test notification. | The network is not involved. |

Two things do change what is allowed, by design. The first time the DNS lockdown goes in (or its
resolver list grows), a program that brings its own DNS-over-HTTPS to a public resolver loses that
route; most fall back to the system resolver, and one that can't stops resolving names. And every
rule update can turn a new signature into a drop: see [Tuning](#tuning).

If DNS or the network does break, these undo progressively more:

    sudo dns-lockdown.sh pause 30          # lift the DNS lockdown for 30 minutes
    sudo systemctl restart ctrld           # ctrld itself is stuck
    sudo systemctl stop suricata-nfqueue   # take Suricata out of the traffic path (start it to put it back)
    (cd controld && sudo ./uninstall.sh)   # remove the DNS lockdown, leave ctrld (its config and binary stay root-only)
    (cd suricata && sudo ./uninstall.sh --keep-logs)   # remove Suricata

### How the kits fit together

- **DNS has two layers.** The firewall chain (`DNSLOCK`, from `controld/`) refuses port 53/853 and
  the fixed IPs of public DoH resolvers. Suricata drops the same traffic by content: plain DNS
  that the firewall exempts for ctrld's own fallback, and TLS/QUIC to public resolvers by hostname.
  Both are generated from one list, `controld/files/doh-resolvers.conf`.
- **The Suricata DNS rules belong to the lockdown.** They drop every plain DNS packet leaving the
  machine, so they are installed only when `ctrld` and the lockdown are in place
  (`/etc/suricata/dns-lockdown.rules`; a placeholder otherwise). Installing Suricata alone on a
  machine without ctrld leaves DNS working.
- **Tetragon watches the other two.** The `stack-tamper` policy logs changes to Suricata's and the
  lockdown's config, rules and root-run scripts, as `tetragon-tamper` does for Tetragon itself.
- **Scheduled jobs never run code from this checkout.** The installers put root-owned copies of the
  check scripts in `/usr/local/lib/suricata-ips` and `/usr/local/lib/tetragon-tools`, and `watch/`
  uses those. A checkout in your home directory is writable by anything running as you.

---

# Suricata IPS

The kit lives in `suricata/`, and the commands in this part are run from there.

## Install

    cd suricata
    sudo ./install.sh                       # install, configure, download rules, go inline
    sudo ./install.sh 192.168.1.20/32       # same, also keeping a trusted host/network in HOME_NET

What it does:

1. Checks the machine is Ubuntu, runs `apt update` and adds the OISF PPA (`ppa:oisf/suricata-stable`)
   if it isn't already configured. The yaml is written for Suricata 8.x; Ubuntu's own archive is
   often on 7.x. An apt pin (`/etc/apt/preferences.d/suricata-8`) keeps it on 8.x.
2. Installs `suricata`, `iptables`, `curl` and `python3`. On a first install it stops Suricata (the
   package starts it in af-packet IDS mode); on a re-run Suricata keeps inspecting traffic.
3. Saves the existing config once to `/var/lib/suricata-installer/suricata.yaml.orig`, then builds
   the new one as a **candidate** (`/etc/suricata/suricata.yaml.new`) from `suricata/files/suricata.yaml`,
   with this machine's default-route interface and HOME_NET filled in (see [HOME_NET](#home_net)).
   CIDRs passed as arguments are written to `/etc/suricata/home-net.extra` and always kept in
   HOME_NET. Installs `drop.conf`, `disable.conf`, `modify.conf`, `local.rules` and the DNS
   lockdown's rules (or their placeholder).
4. Enables the rule sources in `suricata/files/rule-sources.conf` (disabling any no longer listed), then runs
   `suricata-update` to download them, convert the high-confidence rules to drop and leave out the
   categories listed in `disable.conf`.
5. Runs `suricata -T` on the candidate. **If anything fails up to here, the previous files in
   `/etc/suricata` are put back and Suricata is left running as it was**; the firewall is not touched.
   Not rolled back: CIDRs passed as arguments (`home-net.extra`), the enabled rule sources, the rebuilt
   ruleset (run `suricata-update`), the PPA and apt pin from step 1 and any package upgrade from step 2.
6. Makes the candidate live, installs the NFQUEUE firewall script and unit, the systemd override
   that runs Suricata inline (`-q 0`) and sandboxed, logrotate, the daily rule-update timer, the
   weekly filestore clean-up and the HOME_NET updater, and copies `check.sh`, `analyse.py` and
   `files/` to `/usr/local/lib/suricata-ips`. Then it restarts Suricata, or only reloads the rules
   if neither the yaml nor the service settings changed, and waits until it is attached to the queue.

`install.sh` is safe to re-run, e.g. after editing anything in `suricata/files/`. A re-run restarts Suricata
at most once, at the end; `stream.midstream` keeps already-open connections alive through it.

### HOME_NET

This is a laptop, so "home" is this machine, not whatever network it's on. HOME_NET holds:

- this machine's exact IPv4 addresses, on every interface (Wi-Fi, VPN)
- the `/64` of each global or ULA IPv6 address (temporary privacy addresses rotate inside it,
  so it can't be narrower), and this machine's exact link-local addresses
- the whole subnet of each bridge this machine routes for (libvirt, Docker), so the VMs and
  containers behind it are covered by the outbound rules too. A bridge that carries the default
  route is the uplink and is treated like any other interface.
- loopback, plus anything listed in `/etc/suricata/home-net.extra` (one CIDR per line)

Everyone else, including other devices on the same café, hotel or home Wi-Fi, is `EXTERNAL_NET`,
so rules written for attacks coming from outside fire for them too. `/usr/local/sbin/suricata-home-net`
rewrites the line and reloads the rules live (USR2, no traffic interruption) when the addresses change.
It runs from a NetworkManager hook, a 15-minute timer, and before Suricata starts. Each change costs one
rule reload (about a minute of CPU and briefly double the memory).

    sudo suricata-home-net --check      # print the expected value; exits 1 if the config is stale

## Uninstall

    sudo ./uninstall.sh                     # asks for confirmation first
    sudo ./uninstall.sh --yes --keep-logs   # no prompt, keep /var/log/suricata

What it does:

1. Removes the NFQUEUE firewall rules **first**, so traffic is never sent to a stopped Suricata.
2. Stops and disables Suricata, the NFQUEUE unit and the timers, and removes the units,
   the override, the logrotate config and `/usr/local/lib/suricata-ips`.
3. Purges the `suricata` package and deletes `/etc/suricata`, `/var/lib/suricata` and
   `/var/log/suricata` (unless `--keep-logs`).
4. Removes the OISF PPA **only if `install.sh` added it**. If it was already configured, it stays.
5. Checks that no NFQUEUE firewall rules are left.

Packages pulled in as dependencies can then be removed with `sudo apt autoremove`.

## Health check

    sudo ./check.sh                 # standard checks, takes a few seconds
    sudo ./check.sh --config-test   # also runs suricata -T (about a minute)
    sudo ./check.sh --live          # also sends a test request to confirm a known rule fires

`check.sh` is read-only. It prints PASS/WARN/FAIL for the services, the rule-update, HOME_NET and
filestore clean-up timers and whether their last runs failed, the firewall rules (the `SURICATA-NFQ` chain hooked first in mangle
INPUT/OUTPUT/FORWARD for IPv4 and IPv6, nothing left in the filter table where it would bypass UFW),
UFW, kernel queue overflows, config settings, the DNS lockdown's rules, rule age, logrotate, errors
in `suricata.log`, flows seen in both directions, IPv6, and why packets were blocked (rules vs engine
reasons). It exits non-zero if anything fails.

`--live` sends an HTTP request with an apt-style User-Agent to `archive.ubuntu.com`, which triggers
SID 2013504 (an alert-only rule, never dropped) and confirms it appears in `eve.json`.

## Security breakdown of recent activity

    ./analyse.py                    # last 5 minutes
    ./analyse.py --minutes 60 -v    # last hour, including INFO findings
    ./analyse.py --end 13:55        # the 5 minutes up to 13:55 today
    ./analyse.py --end latest       # the 5 minutes up to the newest record (if logging has stopped)
    ./analyse.py --json             # for scripts/cron

| Option                    | Meaning                                                                  |
|---------------------------|--------------------------------------------------------------------------|
| `--minutes N`             | Length of the window (default 5)                                         |
| `--end now\|latest\|TIME` | End of the window: now (default), the newest eve.json record, or a local time (`13:55`, `2026-10-05T13:55`) |
| `--top N`                 | Rows per table (default 10)                                              |
| `-v`, `--verbose`         | Also show INFO findings and flows                                          |
| `--json`                  | Machine-readable output instead of the report                            |
| `--no-color`              | Plain output (automatic when not writing to a terminal)                  |
| `--log-dir`, `--config`   | Other log directory (default `/var/log/suricata`) / suricata.yaml to read HOME_NET from |

`analyse.py` is read-only and uses only the Python standard library. It needs root or membership of the
`suricata` group. Exit status: 0 nothing above LOW, 1 MEDIUM, 2 HIGH/CRITICAL, 3 logs unreadable.

### What it reads

| Source          | Used for                                                                          |
|-----------------|-----------------------------------------------------------------------------------|
| `eve.json`      | Everything: alerts, drops, flows, DNS, TLS, HTTP, files, SSH, anomalies, stats. `eve.json.1` too if the window crosses a rotation |
| `suricata.log`  | Errors, warnings and notices (e.g. rule reloads) during the window                |
| `fast.log`      | Cross-check of the alert count against eve.json                                   |
| `stats.log`     | Engine counters, only if eve.json has no stats records                            |
| `filestore/`    | Files stored by rule matches during the window, matched to their download by sha256 |
| `suricata.yaml` | HOME_NET, to tell local hosts from remote ones (falls back to the private ranges) |

It reads the logs backwards from the end and stops once it passes the start of the window, so the cost
depends on the window, not on the file size: a 5-minute window takes milliseconds and a week of logs
(about 170 MB of eve.json) under a second. Only records in the window are decoded, and of the stats records
only the first and last.

### The report

1. **Engine health**: packets and rate, IPS accepted/blocked, drop reasons, new and active flows, alerts
   (and how many were suppressed by thresholds), app-layer errors, and suricata.log/fast.log counts.
2. **Activity overview**: event counts by type, flows by protocol and direction, top local hosts and remote
   endpoints by traffic, top DNS domains and TLS SNIs. Remote IPs are named from DNS answers, TLS SNI and
   HTTP Host headers seen in the window.
3. **Alerts**: grouped by signature, with count, action (allowed/blocked) and the top source -> destination.
4. **Findings**: everything flagged, worst first, with details.
5. **Correlated flows**: for each flow that raised a real alert, everything else logged on it: the DNS
   lookup that led to it, TLS/HTTP details, files, anomalies, drops and the flow record, plus the flow's
   `community_id` for pivoting (`jq -c 'select(.community_id=="<id>")' /var/log/suricata/eve.json`). Then the
   hosts ranked by combined risk score.
6. **Next steps**: suggested follow-up for the kinds of finding present.

### Severity

| Level    | Meaning                                                                                    |
|----------|--------------------------------------------------------------------------------------------|
| CRITICAL | A severity-1 alert rated Critical by ET that was **allowed**, or a host with several serious signals whose worst was HIGH |
| HIGH     | Severity-1 alert allowed; risky service (SMB, RDP, telnet, databases...) reachable from the internet; attack request that got a 2xx answer; eve.json not written for over 60 s, or empty |
| MEDIUM   | Severity-2 alert allowed, or severity-1 alert blocked; scans from inside; brute force; SSH fan-out; answered connections to risky outbound ports; SSH reachable from the internet; web attacks (attack URLs, scanner user-agents, 20+ 4xx responses); DGA/tunnelling DNS; executable downloads; expired certificates; engine restarts, memcap drops or suricata.log errors |
| LOW      | Severity-2 alert blocked; severity-3 alerts; ET INFO/POLICY/HUNTING/GAMES/CHAT and GPL INFO rules rated severity 1-2; inbound scans; inbound SSH sessions; other exposed services; beaconing; large uploads; obsolete or self-signed TLS; abuse-heavy TLDs; 50+ TXT lookups; a few random-looking domains (fewer than 3); unusual HTTP methods; plain HTTP to bare IPs; suricata.log warnings |
| INFO     | Suricata's own stream/decoder events, "Not Suspicious Traffic", engine-reason drops (e.g. stream errors), TLS without SNI. Hidden unless `-v` |

The overall risk is the worst finding. A blocked alert is rated one level lower than an allowed one, since
the IPS has already stopped it.

### Detections and thresholds

All counts are within the window.

| Finding                     | Triggered by                                                                     |
|-----------------------------|----------------------------------------------------------------------------------|
| Port scan                   | One source, 15+ unanswered TCP ports on one host (MEDIUM from inside, LOW from outside) |
| Sweep                       | One source, one port, 15+ hosts without reply                                    |
| Exposed service             | External host completed a TCP connection to a local host (port below 49152; flows that look reversed by midstream pickup are ignored) |
| SSH brute force             | 10+ connections from one external host to port 22 on one local host             |
| SSH fan-out                 | One local host opening SSH to 10+ different external hosts                       |
| Risky outbound port         | Answered connection out to telnet, NetBIOS, SMB, RDP, IRC, Tor, SOCKS, 4444, 5555, 31337 |
| Large upload                | 100 MB+ from one local host to one remote host                                   |
| Beaconing                   | 6+ flows from one local host to the same remote host/port, 5 s+ apart, jitter 15% or less (DNS/NTP excluded) |
| NXDOMAIN-heavy DNS          | 15+ NXDOMAIN answers, 30%+ of the host's lookups, 10+ different names            |
| Random-looking domains      | Registered-domain label of 12+ characters, entropy 3.5+, 2+ digits               |
| DNS tunnelling              | 30+ different subdomains of one domain, averaging 40+ characters                 |
| TXT lookups                 | 50+ TXT lookups from one host (LOW)                                              |
| Abuse-heavy TLDs            | Lookups in `.zip`, `.top`, `.xyz`, `.tk`, `.icu` and similar                     |
| TLS                         | Expired certificate, self-signed certificate, SSLv2/SSLv3/TLS 1.0/1.1, no SNI (external servers only) |
| Web attacks (inbound)       | Attack patterns in URLs (traversal, `/etc/passwd`, `${jndi:`, SQL injection, `.env`, `.git`...), scanner/tool user-agents, 20+ 4xx responses, unusual methods (PUT, DELETE, PROPFIND...) |
| HTTP (outbound)             | Requests straight to IP addresses; scripted clients (curl, python, Go...) as INFO |
| Executable download         | File name, magic or content type of an executable/script (exe, dll, ps1, sh, jar, apk...) |
| Anomalies                   | 50+ protocol anomalies (LOW), otherwise INFO                                     |
| Engine pressure             | Any memcap-drop, emergency-mode, queue-overflow, filesystem-error, kernel-drop, reassembly-gap, exception-policy, NFQ-error or invalid-decoder-packet counter increased |
| Restart                     | Uptime went down between two stats records                                      |

### Correlation

Every finding records the hosts it involves. Each host gets a score (CRITICAL 40, HIGH 20, MEDIUM 8, LOW 2).
A host involved in 2+ kinds of finding with a score of 10+ gets a **correlated** finding listing them, with a
timeline of its alerts, rule drops and files. If 2+ of those kinds are MEDIUM or worse, it is raised one
severity level, since independent signals pointing at the same host are stronger than any one alone. Local
hosts are listed first, and a remote host whose findings are already all shown under a local one isn't repeated.

For example, a malware check-in shows up as: a DNS lookup of an unfamiliar domain, an alert on the TLS session
to it, beaconing to the same IP every 30 s and an executable downloaded from it, all under one host.

### Running it on a schedule

The exit status makes it usable from cron, e.g. to keep a copy of every report at MEDIUM or above (in the crontab
of root or of a user in the `suricata` group):

    */5 * * * * /path/to/analyse.py --no-color > ~/suricata-report.txt || cp ~/suricata-report.txt ~/suricata-report-$(date +\%F-\%H\%M).txt

### Limitations

- The thresholds are heuristics for a small network and may need tuning for busy ones (they are literals in the
  detection methods of `analyse.py`; the table above lists them).
- Beaconing also matches normal keep-alives and polling (it is LOW unless the same host has other findings).
- SSH brute force is judged by connection count only; the logs can't show whether a login succeeded.
- With DNS over HTTPS/TLS (e.g. Control D), Suricata sees few DNS lookups, so the DNS checks and naming
  of IPs rely mostly on TLS SNI.
- Over long windows with restarts, the engine counters cover only the time since the last restart.

## What gets installed

| From `suricata/files/`                   | Installed to                                            |
|---------------------------------|---------------------------------------------------------|
| `suricata.yaml`                 | `/etc/suricata/suricata.yaml` (`@DEFAULT_IFACE@` and HOME_NET filled in) |
| `drop.conf`, `disable.conf`, `modify.conf` | `/etc/suricata/` (rules converted to drop / left out / tweaked by suricata-update) |
| `rule-sources.conf`             | not copied: the list of `suricata-update` sources to enable |
| `suricata-nfqueue-apply.sh`     | `/usr/local/sbin/` (`start` builds / `stop` removes the `SURICATA-NFQ` chain) |
| `suricata-nfqueue.service`      | `/etc/systemd/system/` (applies the rules at boot, removes them on stop) |
| `suricata-override.conf`        | `/etc/systemd/system/suricata.service.d/override.conf` (runs with `-q 0`) |
| `suricata-rules-update.{service,timer}` | `/etc/systemd/system/` (daily sandboxed `suricata-update` + live reload) |
| `suricata-filestore-prune.{service,timer}` | `/etc/systemd/system/` (weekly: deletes extracted files older than 30 days) |
| `local.rules`                   | `/etc/suricata/local.rules` (this machine's own rules; suricata-update leaves it alone). Holds the alerts for the echo ids VoidLink's rootkit takes commands on; see the file for what they can and cannot see here |
| (generated by `controld/`)      | `/etc/suricata/dns-lockdown.rules` (the DNS lockdown's rules, or a placeholder) |
| `suricata-home-net.sh`          | `/usr/local/sbin/suricata-home-net` (keeps HOME_NET on this machine's addresses) |
| `suricata-home-net.{service,timer}` | `/etc/systemd/system/` (runs it; timer every 15 min) |
| `90-suricata-home-net`          | `/etc/NetworkManager/dispatcher.d/` (runs it on network changes) |
| `suricata.apt-pin`              | `/etc/apt/preferences.d/suricata-8` (keeps apt on Suricata 8.x) |
| `suricata.logrotate`            | `/etc/logrotate.d/suricata` (size-based, 200M x 5)       |
| `check.sh`, `analyse.py`, `files/` | `/usr/local/lib/suricata-ips/` (root-owned copies for scheduled runs) |

Config highlights vs the stock yaml: `stream.midstream: true`, HOME_NET = this machine only,
stream checksum validation off (offloaded checksums otherwise cause false drops), NFQ `fail-open: no`,
eve.json with payloads, community-id, drop and verdict logging, file-store for rule-matched files,
Landlock sandbox on, core dumps off (a dump would hold inspected traffic), stats every 60 s to
eve.json only (no `stats.log`).

## Rules and blocking policy

Sources (`suricata/files/rule-sources.conf`):

| Source                     | What it covers                                   |
|----------------------------|--------------------------------------------------|
| `et/open`                  | Emerging Threats Open, the main ruleset          |
| `abuse.ch/sslbl-blacklist` | TLS certificates used by malware C2 servers      |
| `abuse.ch/feodotracker`    | Botnet C2 IPs (Emotet, QakBot, Dridex, ...)      |
| `abuse.ch/urlhaus`         | Malware distribution URLs (plain HTTP only)      |

Converted to drop (`suricata/files/drop.conf`):

- classtypes `trojan-activity`, `command-and-control`, `exploit-kit`, `domain-c2`, `credential-theft`
- ET groups `emerging-malware`, `emerging-mobile_malware`, `emerging-coinminer`, `ciarmy`, `compromised`, `drop`
- every ET rule rated `confidence High` with severity `Major` or `Critical`
- Suricata's own stream rule 2210057 (data injected into a TCP handshake), which ships as a drop;
  `suricata/files/modify.conf` no longer turns it back into an alert
- all abuse.ch rules (SSLBL by message; Feodo Tracker and URLhaus are `trojan-activity`)

The ET categories that describe policy or informational activity rather than attacks (INFO, HUNTING,
POLICY, GAMES, CHAT, P2P, DNS, DYN_DNS, TOR, USER_AGENTS) stay alert-only, for the classtype lines as
well as the confidence line. The whole-group lines are not affected.

Left out altogether (`suricata/files/disable.conf`): the ActiveX, retired and SCADA categories, which can't
apply to this machine (about 700 rules). Three larger alert-only categories (web applications and
web servers hosted here, dynamic-DNS lookups: about 13,000 rules) are listed there commented out;
uncomment them if they are only noise for you. That is where most of the memory and reload time
there is to save would come from.

DNS lockdown rules (`/etc/suricata/dns-lockdown.rules`, installed with `controld/`): plain DNS (53)
and DNS-over-TLS/QUIC (853) leaving the machine are dropped, as are TLS (DoH) and QUIC (DoH3)
connections whose SNI is a well-known public DoH resolver. See [Control D DNS lockdown](#control-d-dns-lockdown).

Everything else alerts only. With all sources that's about 110k enabled rules, most of them set to
drop. Loading them takes about 50 s and well over 1 GB of RAM, and a live reload briefly needs about
double that. When `drop.conf` was introduced, it was checked against this machine's alert history:
none of the normal traffic seen would have been blocked.

## Safety

- **Suricata down → traffic passes.** The NFQUEUE rule uses `--queue-bypass`: if Suricata is
  stopped, restarting or crashed, traffic flows uninspected rather than being blocked, so a failed
  start can't cut the network (or an SSH session). To keep that window short, systemd restarts
  Suricata 1 s after it exits for any reason, and apt is pinned to 8.x so an upgrade can't leave it
  unable to start.
- **A failed install leaves the running engine alone.** The new config is tested as a candidate while
  Suricata keeps running on the old one; on any failure the previous config files in `/etc/suricata`
  are put back. `home-net.extra`, the enabled rule sources, the rebuilt ruleset and any package
  upgrade are not undone.
- **Sandboxed.** Suricata runs with systemd hardening (read-only system, no kernel or namespace
  access) and Landlock (once started it can only touch its logs, `/var/lib/suricata` and `/run`).
  The daily `suricata-update` runs read-only except `/var/lib/suricata`, with no network admin or
  other privileged capabilities.
- **Suricata overloaded → excess packets dropped.** NFQ runs with `fail-open: no`: if the queue
  fills because Suricata can't keep up, packets are dropped rather than passed uninspected (TCP
  retransmits them). `check.sh` reports queue overflows; if they appear regularly, investigate
  load or set `fail-open: yes` in `suricata/files/suricata.yaml` and re-run `install.sh`.
- The rules sit in the mangle table, in a chain of their own (`SURICATA-NFQ`), so an ACCEPT verdict
  from Suricata still goes through UFW and stop/start only ever touch rules this kit created.
- The daily rule update tests the new ruleset and keeps the old one if the test fails, then reloads
  rules live (no restart). `check.sh` fails if the last update failed, not only if the rules are old.

## Tuning

Something legitimate blocked? Find its SID in `/var/log/suricata/eve.json` (`"event_type":"drop"`
or alerts with `"action":"blocked"`), add it to `suricata/files/disable.conf` (or to `suricata/files/modify.conf`
as `<sid> "drop" "alert"` to keep the alert), then re-run `suricata/install.sh`. If nothing else changed, that
reloads the rules without restarting Suricata.

---

# Control D DNS lockdown

Needs `ctrld` installed, running and answering on `127.0.0.1:53` first (the installer checks and
refuses otherwise, so DNS is never locked to a dead resolver).

The kit assumes the layout Control D's own installer produces: a systemd service named `ctrld`, the
binary at `/usr/local/bin/ctrld`, its config in `/etc/controld`, optional logs at `/var/log/ctrld.log`
and `/var/log/ctrld.err.log`, and a listener on `127.0.0.1:53`. A different layout needs the paths
edited throughout `controld/` (the installer, uninstaller, `verify.sh` and the files under `files/`)
and in `tetragon/policies/stack-tamper.yaml`.

    cd controld
    sudo ./install.sh                  # block direct DNS and public DoH, sandbox ctrld, lock browsers
    sudo MODE=redirect ./install.sh    # redirect hard-coded IPv4 resolvers to ctrld instead of refusing
                                       # (later runs keep it; MODE=block switches back)
    ./verify.sh                        # prove it: the main bypass routes (plain DNS, DoT, DoH) are tried and must fail
    sudo ./uninstall.sh

The installer ends by checking that the chain is in place for IPv4 and IPv6 with ctrld let through it,
and runs `verify.sh`; if either finds a fault it says so and exits non-zero. ctrld is always sandboxed
(the old `HARDEN=0` is gone).

What it puts in place:

- **Firewall** (`/usr/local/sbin/dns-lockdown.sh`, `dns-lockdown.service`): a `DNSLOCK` chain, first
  in filter OUTPUT, refusing 53, 853, mDNS and LLMNR to anything off-box and 443 to the fixed IPs of
  public DoH resolvers. Loopback and ctrld's own cgroup are exempt. A twin chain, `DNSLOCK-FWD`, is
  first in FORWARD and covers VMs and containers routed through this machine (it is separate because
  the kernel does not allow a cgroup match on forwarded traffic).
- **Suricata rules**, if Suricata is installed: see above. Without Suricata only the firewall layer
  exists; `../suricata/install.sh` adds the rules when it is run afterwards.
- **One resolver list** for both: `controld/files/doh-resolvers.conf`. Add a hostname or IP there and re-run
  `install.sh`; hostnames become Suricata SNI rules, IPs become firewall rules.
- **Browsers**: Firefox and the Chromium family (Chromium, and Chrome, Brave and Edge if installed)
  get their own DoH switched off and locked by policy, so they use the system resolver, i.e. ctrld.
  The policy files are world-readable, so they deliberately do not contain the Control D profile URL.
- **ctrld itself**: binary, config and logs made root-only, and a systemd sandbox
  (`controld/files/ctrld-60-hardening.conf`). ctrld is restarted only when that file changed. If it doesn't
  come back resolving, both on `127.0.0.1` and through `/etc/resolv.conf`, the previous sandbox is
  put back (or the sandbox is removed, if there was none) and the installer carries on.
  `MemoryDenyWriteExecute` is deliberately not in it: the ctrld release binary unpacks itself into
  executable memory at start and crashes under that option.

### When ctrld is down

The firewall chain does not wait for ctrld. At boot, and whenever ctrld stops or cannot reach Control D,
the chain stays in place, so lookups fail rather than slip past the filter: here the kit fails closed,
on purpose. The installer is the one place that checks first (it never locks DNS to a resolver that is
not answering, and lifts the lock again if ctrld stops resolving during the install). Afterwards the
alerting tells you: `ips-watch` reports ctrld not running, and ctrld running but not answering.
`sudo systemctl restart ctrld` is the first thing to try; `(cd controld && sudo ./uninstall.sh)` removes
the lock if ctrld cannot be fixed.

### Captive portals

A hotel or café login page only loads if the network's own DNS can be reached, which the lockdown
forbids. Lift it for a few minutes:

    sudo dns-lockdown.sh pause         # 10 minutes; `pause 30` for longer (60 at most)
    sudo dns-lockdown.sh resume        # re-lock now
    sudo dns-lockdown.sh status

While paused, plain DNS on port 53 may leave the machine, and nothing else changes: port 53 is
accepted ahead of the lockdown chain, of Suricata, and of any "deny out 53" rule another firewall has
of its own (`ufw deny out 53`, for example). DoT and the public DoH resolvers stay blocked. It
re-locks by itself at the stated time, also after a reboot, and `verify.sh` and the alerting know it
is deliberate.

The pause only opens the door. Programs still ask ctrld, and ctrld passes a lookup to the network's
own DNS only when `leak_on_upstream_failure` is on in its config (its default on a desktop). With
that option off, nothing uses the open port unless you point a lookup at the network's resolver
yourself, for example `dig @192.0.2.1 login.example` with the address your DHCP lease gave you.

---

# Tetragon

    tetragon/local_install.sh               # install or upgrade, enable at boot, start
    sudo tetragon/check.sh                  # health check; --canary also triggers a real alert
    tetragon/local_uninstall.sh [--purge]   # --purge also deletes the event logs

`local_install.sh` downloads the pinned release (checksum pinned in `config.sh`), installs it as a
systemd service that starts before ordinary services at boot, and loads the policies in `policies/`.
Its header documents every file it installs. `run.sh`/`stop.sh` run the same thing in Docker without
installing anything, which is handy for trying a policy change but has no boot gate, journal copy
or health check.

Everything Tetragon sees goes to `/var/log/tetragon/tetragon.log` (root-only), minus what
`export-denylist.jsonl` filters out. Policy hits are also copied into the journal
(`journalctl -t tetragon-alerts`), a second record that deleting the log directory does not remove.

| Policy | Logs |
|--------|------|
| `sensitive-files` | Reads of `/etc/shadow`, sudoers, SSH and GPG private keys, cloud and Docker credentials, browser password and cookie stores, the login keyring and CLI tokens, by anything other than the program that owns them |
| `persistence` | Writes, symlinks (`systemctl enable`), hard links and renames into cron, systemd, autostart, shell start-up files, PAM, apt hooks and similar |
| `boot-config` | Writes, deletions and renames in the boot configuration: `/etc/default/grub`, `/etc/grub.d`, `/boot` (GRUB, EFI binaries, kernels, initrds), the kernel hooks in `/etc/kernel` and what goes into the initrd (`/etc/initramfs-tools`); also a module written or moved into `/usr/lib/modules` by anything but dpkg. Kernel updates, `update-grub`, `depmod` and DKMS builds show up here; anything else is worth a look |
| `privilege-escalation` | Processes switching to uid 0. One round trip is not logged: a root process coming back from apt's sandbox user `_apt` (uid 42), which libapt's downloader does on every `apt update`, unattended-upgrade and Ubuntu Pro cache refresh; see the policy header |
| `setuid-files` | A file being given the setuid bit |
| `kernel-tampering`, `monitor-kernel-modules` | eBPF program loads, eBPF maps created (with their names) and perf events opened (a kprobe attached that way names its function), ptrace-style access to other processes, kernel module loads and unloads (a load lists the module's taint flags), and a module loaded from a file outside `/usr/lib/modules` |
| `suspicious-exec` | Programs run from `/dev/shm`. Programs with no file at all (memfd, deleted) are picked up from exec events by the journal copy |
| `desktop-settings` | Writes to `~/.config/dconf/` (the GNOME settings: notifications and Do Not Disturb, screen lock, shell extensions, custom shortcuts) by anything but `dconf-service`, and files moved into it. `dconf-service` rewrites it on every login and unlock and is not logged; so a setting changed through the normal settings route is not flagged either, only an edit that went round it |
| `device-access` | Unexpected programs opening keyboards, cameras, HID devices and raw audio devices. Notifies like every policy except `tcp-listen`: until dismissed. Microphone or camera use that goes through PipeWire is not seen here, since PipeWire is the one opening the device (for the microphone, see `microphone`) |
| `microphone` | Every open of a microphone (any ALSA capture device, any sound card) by anything, PipeWire included, through the kernel's `snd_pcm_capture_open`. The notification names the apps PipeWire says are recording. Not seen: Bluetooth headset microphones |
| `screen-recorder` | GNOME Shell's built-in screen recorder service (`org.gnome.Shell.Screencast`) starting. Not used by Teams or browsers for screen sharing. Switched off on this laptop (see the policy header), so any event means something started it by another route |
| `tcp-connect`, `tcp-listen` | Outbound TCP connections; programs starting to listen on a network-reachable address |
| `tetragon-tamper`, `stack-tamper` | Changes to Tetragon's own logs, config and binaries; changes to Suricata's and the DNS lockdown's config, rules and scripts, and to Suricata's logs |

All policies observe only; nothing is blocked or killed.

Per-machine settings:

- **Whose home directory is watched.** Policy files say `@HOME@`; the installer fills in the home of
  whoever runs it through sudo (`WATCH_USER=name ./local_install.sh` to choose).
- **`export-denylist.jsonl`** and the container networks in `policies/tcp-connect.yaml` name this
  machine's own containers and health checks. Adjust them to yours. Every denylist line must be
  limited to exec events or one policy and tie arguments to a root-owned parent program, otherwise it
  becomes a way to hide from the log; `make lint` and `check.sh` both check this. Health checks are
  matched by their whole command line. One written as a single string runs through a shell, and what
  that shell starts cannot be tied to the container runtime, so it stays in the log: write health
  checks in exec form (`test: ["CMD", "prog", "arg"]`) if you want them gone completely.
- **Excluded programs are matched by their real path**, not a symlink to it (on newer Ubuntu
  `/usr/bin/sudo` is `/usr/lib/cargo/bin/sudo`).
- `/etc/tetragon` is root-only, because the policies and denylist spell out what is and isn't
  watched. This checkout is as private as wherever you keep it.

The web viewer (`http://127.0.0.1:8099`) only serves the event stream to a browser that has the
token: open the link in `sudo cat /etc/tetragon/viewer-url` once and the browser remembers it.

A Tetragon limit worth knowing when editing policies: one policy can hold at most 8 prefix lists and
8 exact-match lists across all its hooks, and 5 selectors per hook. `make lint` checks all three.

---

# Alerting

    cd watch
    sudo ./install.sh        # after the other kits
    sudo ./uninstall.sh

| Piece | What it does |
|-------|--------------|
| `ips-watch.timer` | Every 15 minutes runs Suricata's and Tetragon's health checks, checks that ctrld is running and answers a lookup (`DNS_TEST_DOMAIN`) and that the `DNSLOCK` chain is there, and runs `analyse.py` over the last 15 minutes. Health problems notify when they appear, change or clear (and every 6 hours while they last). Suricata findings from MEDIUM up go to the journal; from HIGH up (`NOTIFY_MIN`) also to the desktop; one already reported in the last hour (`REPEAT_MIN`) is not repeated, even when its counts have changed. If `analyse.py` itself cannot run, that is reported as a health problem. Only FAIL lines of the health checks notify; warnings appear only when you run `check.sh` by hand. |
| `tetragon-notify.service` | A desktop notification for each Tetragon policy hit and fileless exec that isn't on the ignore list. The same policy and program notify at most once per 10 minutes, and at most 5 notifications per 5 minutes are shown. Tampering with the watchers themselves (`tetragon-tamper`, `stack-tamper`) is counted separately: each different file notifies on its own, a burst of other alerts does not hold it back, and its own limit is 20 per 5 minutes. When others are held back, one notice says so. |
| `ips-notify` | What both use: always writes to the journal (`journalctl -t ips-alert`), and notifies every logged-in desktop user. It talks to the notification service with `gdbus`, not `notify-send`: Ubuntu's AppArmor profile for `notify-send` refuses its session-bus connection inside the watcher services' sandbox, which silently lost every banner (`notify-send` is only the fallback). It also journals what became of the notification: `journalctl -t ips-notify` for accepted by the desktop or nobody to notify, and a failed one is an alert in `ips-alert`. "Accepted" is not "seen": Do Not Disturb, screen sharing and full screen can still hide the banner. `sudo ips-notify normal "Test" "It works"` |

Tuning lives in `watch/files/`: `ips-watch.conf` (thresholds) and `tetragon-ignore.conf` (which
policy hits stay off the screen). The ignore list never removes anything from the journal or from
Tetragon's log. To see what your machine produces and what the list drops:

    sudo journalctl -t tetragon-alerts --since -1d -o cat \
      | sudo /usr/local/lib/ips-watch/tetragon-notify.py --print | sort | uniq -c | sort -rn

It needs sudo: the ignore list is root-only.

Expect to tune it during the first days: the shipped list covers a stock Ubuntu desktop with
rootless Docker, and anything else that routinely trips a policy on your machine will notify until
you add it. `sudo tetragon/check.sh --canary` is an end-to-end test: it reads one byte of
`/etc/shadow` and a notification should appear.

---

# Checks and tests

    sudo ./status.sh         # every kit's health check, with a summary
    make lint                # syntax of the scripts, Python, Tetragon policies, export denylist, generated DNS rules, JSON and the kits' systemd units; changes nothing
    sudo make test           # the firewall scripts in a throwaway network namespace; analyse.py and the alerting on synthetic input
    sudo tests/dry-run.sh X  # rehearse installer X against copies of the system directories
    make vm-test             # Suricata kit: install -> check -> uninstall in a fresh Ubuntu VM (needs multipass)

`make lint` uses `shellcheck` and PyYAML when they are installed and says what it skipped when they
are not. It also parses `suricata/files/suricata.yaml` and the regexes in `suricata/files/drop.conf`, the Python inside
`ips-watch`, ctrld's drop-ins, the units `tetragon/local_install.sh` writes, the tmpfiles and logrotate
files, and notices Python
files missing from the Makefile list. Not checked: Dockerfile, nginx, PowerShell/cmd, HTML and the
plain `.conf` lists other than the notifier ignore list. `sudo make test` builds and tears down the real `SURICATA-NFQ`, `DNSLOCK` and pause rules
(including the upgrade from the older rule layout) in a network namespace with its own empty
firewall, so this machine's rules are never touched.

`tests/dry-run.sh` runs an installer in a private mount namespace where `/etc`, `/usr/local`,
`/var/lib` and `/var/log` are overlays, and replaces `systemctl` (for anything but queries), `apt-get`
and the notification commands with stubs that record the call. The installer downloads, generates
and tests exactly as it would; at the end you get the list of service changes it would have made and
the files it would have written. It cannot show whether services come back after a restart, since
none happens. A config test starts a second Suricata engine; in the dry run it gets an empty
`/run/suricata` of its own, away from the running engine's. `controld/verify.sh` still sends its real probes and reports on the lockdown as it is.

`make vm-test` is new and has not been run yet (it was written on a machine without multipass);
treat its first run as a test of the script too.

## Rolling out to a new machine

1. Install `ctrld` from Control D (see [Control D DNS lockdown](#control-d-dns-lockdown) for the layout it must have) if you want the DNS lockdown.
2. Copy this folder to the machine and follow [Quick start](#quick-start).
3. Go through the per-machine settings under [Tetragon](#tetragon) and the notification ignore list.
4. Before relying on it widely, run `make vm-test` (or do one install → check → uninstall cycle of
   the Suricata kit on a fresh Ubuntu VM by hand). `make vm-test` covers the Suricata kit only; run
   `controld/install.sh`, `verify.sh` and `uninstall.sh` by hand once as well.
