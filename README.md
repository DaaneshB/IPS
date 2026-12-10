# Signature-Based Intrusion Prevention System (IPS)

A high-performance, signature-based Intrusion Prevention System built with Python and Scapy for real-time network traffic monitoring and automated threat response.

## Overview

The IPS is engineered for production-grade network defense, continuously monitoring inbound TCP and UDP traffic across critical ports (FTP, SSH, SMTP, HTTP, HTTPS, LDAP, MySQL, PostgreSQL) to detect and block malicious patterns in real-time. The system achieves sub-second response times from threat detection to firewall rule deployment.

## Key Features

### Real-time Packet Inspection Pipeline
- **TCP Payload Analysis**: Decodes and inspects packet contents with error tolerance
- **Optimized Processing**: Non-blocking packet capture with configurable memory management
- **High Throughput**: Engineered to handle 10000+ packets per second
- **Multi-Port Monitoring**: Inspects traffic across 10+ critical ports simultaneously

### Signature-Based Detection Engine
Detects and blocks 30+ attack patterns including:

**SQL Injection Attacks**
- Union-based SQL injection
- Boolean-based blind SQL injection  
- Time-based blind SQL injection

**Cross-Site Scripting (XSS)**
- HTML script tag injection
- JavaScript event handler injection

**Directory Traversal**
- Linux path traversal (/etc/shadow)
- Windows path traversal (\windows\system32)
- Dot-dot directory traversal attacks

**Automated Vulnerability Scanners**
- sqlmap detection
- Nikto web scanner detection
- Nmap NSE script detection

**Remote Code Execution (RCE)**
- PHP reverse shell exploitation (c99.php)
- Log4j JNDI injection (CVE-2021-44228)
- Command injection (Linux and Windows variants)

### Automated IP Blocking with Sub-Second Response
- Immediate firewall rule deployment (iptables on Linux, netsh on Windows)
- Response time tracking from detection to block execution
- Duplicate blocking prevention with in-memory cache
- Error handling and retry logic

### Comprehensive Event Logging & Forensics
- Structured logging with millisecond-precision timestamps
- Complete forensic data capture:
  - Source IP address
  - Attack type/signature matched
  - Destination port
  - Detection time
  - Block execution time
  - Total response time
- Real-time console output for monitoring
- Persistent file logging for threat intelligence analysis

### Performance Metrics & Monitoring
- Real-time throughput calculation (packets/second), recomputed on a wall-clock
  interval and decaying to zero when traffic stops, so the number answers "is
  this sensor still receiving?" rather than reporting whatever it last saw
- Detection latency tracking (milliseconds)
- Pre-formatted statistics summary on shutdown
- Performance optimization via selective packet storage

### Bounded threshold state

Per-source threshold counters are capped (`ThresholdTracker.MAX_TRACKED`,
default 50,000). Source addresses come off the wire and are trivially spoofed,
so without a cap an attacker could spray random sources and exhaust the
sensor's memory — defeating the IPS with the very traffic it exists to catch.
Measured before the cap: 200,000 spoofed sources retained 200,000 entries and
145 MB, in 0.7 s.

Eviction is singletons-first, then least-recently-seen, so a sprayer's one-hit
entries go before an address that is actually attacking. At the default cap a
persistent attacker still trips the threshold at every attacker-to-spray ratio
tested (down to 1 in 500).

**The limit, stated plainly:** an attacker whose hit rate is far below the rate
at which the cap is churning will have their counter evicted between hits and
will not be blocked. This is inherent to bounding the state at all. It is made
observable rather than silent — `evictions` in `get_stats()` climbs under that
condition, and a spike there is itself the detection signal. Alert on
`evictions`, not only on blocks.


### Packet Processing Pipeline
```
1. Packet Capture (Scapy layer 2/3)
   ↓
2. Layer Filtering (IP + TCP validation)
   ↓
3. Payload Extraction (Raw layer decoding)
   ↓
4. Pattern Matching (Rule engine against 30+ signatures)
   ↓
5. Threat Response (Automated IP blocking)
   ↓
6. Forensic Logging (Detailed event documentation)
```

## Running the Tests

The detection engine, configuration loader, metrics, and response logic are
covered by a pytest suite that runs without root or a live interface:

```powershell
.\.venv\Scripts\Activate.ps1      # created by ..\scripts\setup-venvs.ps1
pytest
```

This project has its own virtual environment at `IPS/.venv`, separate from
the other two in the workspace, so a dependency it fails to declare shows up
here rather than being silently satisfied by a neighbour. To build it from
scratch:

```powershell
cd ..; .\scripts\setup-venvs.ps1     # all three projects
```

or by hand:

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r REQUIREMENTS.txt
```

`pyahocorasick` is listed but optional -- the matcher falls back to a naive
scan without it. **Live packet capture additionally needs
[Npcap](https://npcap.com); the test suite and the dashboard do not**, since
they read logs and synthetic traffic rather than an interface.


## Running it

Install once, then it runs from anywhere:

```powershell
cd IPS
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -e ".[dev,dashboard]"
```

or `..\scripts\setup-venvs.ps1` for this and the other two projects together.

| | |
|---|---|
| `ips-sniffer` | live capture (needs Administrator/root) |
| `ips-simulate --rate 8` | synthetic traffic, no privileges |
| `ips-unblock --list` | firewall rules this IPS installed |
| `python -m dashboard.app` | the per-sensor dashboard |

Why the install step matters: the modules import each other as top-level
packages, which only resolves when the repository root is on `sys.path`. That
made exactly one invocation work --
`cd IPS && python -m Handling.sniffer` -- while
`python Handling\sniffer.py` and any absolute path failed with
`ModuleNotFoundError: No module named 'Configurations'`, because running a
script puts the *script's* directory on the path, not the root. The obvious
thing to type was the broken one. `pip install -e .` fixes every form, and
the entry points above need no path at all.

## Live packet capture

Needs [Npcap](https://npcap.com) on Windows (libpcap elsewhere) **and
Administrator/root** — raw capture is privileged. Everything else in this
repository, including the test suite and the dashboard, runs unprivileged
against logs and synthetic traffic.

### Read this before the first live run

In `block` mode a detection installs a real firewall rule: `netsh advfirewall`
on Windows, `iptables -A INPUT -s <ip> -j DROP` elsewhere. **The Windows rule
persists across reboots.** A false positive on your own default gateway or
DNS resolver will cut the machine's connectivity, and it will stay cut.

So start in alert mode, on one interface, with the addresses you cannot
afford to lose allowlisted:

```powershell
$env:IPS_MODE = "alert"                      # detect and log, install nothing
$env:IPS_ALLOWED_IPS = "192.168.1.1,8.8.8.8" # gateway, resolver -- never blocked
$env:IPS_INTERFACE = "Ethernet"              # see below
python -m Handling.sniffer
```

`IPS_MODE` accepts `alert` or `block` and refuses anything else rather than
guessing. Both it and `IPS_ALLOWED_IPS` used to be editable only in
`Configurations/config.py`, which meant the safe way to start was also the
inconvenient way.

Watch what it *would* have blocked for a while. Only then switch
`IPS_MODE=block`.

### Finding the interface name

`IPS_INTERFACE` defaults to `lo`, which is not a Windows interface name:

```powershell
python -c "from scapy.all import get_windows_if_list; [print(i['name']) for i in get_windows_if_list()]"
```

### Undoing blocks

```powershell
python tools/unblock.py --list             # what this IPS has blocked
python tools/unblock.py 198.51.100.4       # remove one
python tools/unblock.py --all              # remove every rule it installed
python tools/unblock.py --all --dry-run    # print the commands only
```

Rules are read back from the firewall itself, not from process memory, since
they outlive the process that installed them — which is the reason this
exists. Removing a rule that is already gone counts as success, so cleanup
never requires knowing what is still blocked.

## Live Demo — Traffic Simulator

The IPS can be demonstrated without root, scapy capture, or real attack
traffic. `tools/traffic_simulator.py` replays benign and malicious payloads
through the **production** `PatternMatcher` and threshold-blocking logic —
only packet capture and the firewall side effect are bypassed. Simulated
sources use RFC 5737 documentation addresses.

```
python tools/traffic_simulator.py --rate 5 --attack-ratio 0.3
```

Flags: `--rate` events/sec, `--duration` seconds (0 = run until Ctrl+C),
`--attack-ratio` fraction of malicious events, `--seed` for reproducible
runs, `--log-file` to override the log path.

## SIEM Dashboard

> **Launching the HTML UI:** the dashboard *is* an HTML app served locally.
> Run `python -m dashboard.app` and it starts the server and pops the page
> open in your browser at `http://127.0.0.1:5000`. No build step, no separate
> web server — one command. (`IPS_DASHBOARD_OPEN_BROWSER=0` to skip the
> auto-open on a headless/remote host.)


A SOC-style dashboard over `ips_events.log`: live event feed (server-sent
events), events-over-time and attack-mix charts, top attacking sources,
blocked IPs. Read-only: every route is a GET, and nothing in it mutates
rules, mode, firewall state or the event log. Works with the real sniffer or
the simulator.

```
pip install -r REQUIREMENTS.txt
python -m dashboard.app                      # opens http://127.0.0.1:5000 in your browser
python tools/traffic_simulator.py --rate 5   # optional: background traffic (or run the real IPS)
```

`python -m dashboard.app` launches the HTML UI and opens it in your default
browser automatically (disable with `IPS_DASHBOARD_OPEN_BROWSER=0`). The
dashboard binds to localhost only.

### Generating traffic

Use the simulator, which runs through the same matcher and threshold logic as
the sniffer:

```
python tools/traffic_simulator.py --rate 5 --attack-ratio 0.3
```

The dashboard used to carry an **Inject Synthetic Traffic** panel backed by
`POST /api/inject`. It has been removed, and the reason is worth keeping: it
took a caller-chosen source address and appended `[ALERT]` and `[BLOCK]`
lines to `ips_events.log` -- the file this project calls its source of
forensic truth -- unauthenticated and enabled by default. The SIEM then
stored those lines as events reading `action=Denied`,
`disposition=Blocked`, `confidence=High`, with a `firewall_rule` naming a
DROP that was never installed. The only marker was the word "(injected)" in
a free-text message, and nothing downstream filtered on it, so *"how many of
my detections were actually enforced?"* -- the question the alert/block
distinction exists to answer -- could not be answered.

It also broke this project's own rule that the dashboard is read-only. The
simulator does the same job without writing fiction into the forensic log.

See `learning.md` for the original design rationale.
