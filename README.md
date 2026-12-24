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


## Measuring detection (`ips-eval`)

`ips-eval` replays a labelled pcap corpus through the sensor's own packet
extraction and matcher, offline, and reports detection and false-positive
counts with 95% intervals plus throughput. It forces alert mode, turns the
SIEM hook off and logs to a temporary file, so it never touches the firewall.

```powershell
python tools/ips_eval.py baseline     # build the corpus, measure, write docs/EVAL_BASELINE.md
python tools/ips_eval.py build --check
```

The corpus is built from the SIEM repository checked out beside this one
(rule test vectors, `samples/benign*.log`) plus `rules.json`, into
`eval-out/` (not committed). Every corpus is synthetic and the baseline says
so next to each number. `docs/eval/MANIFEST.json` pins the inputs and the
pcaps by SHA-256; when a rule or corpus changes, a test fails until the
baseline is re-measured, so every detection change is reported against the
previous numbers. [`docs/EVAL_BASELINE.md`](docs/EVAL_BASELINE.md) holds the
current ones.

`ips-eval run --pcap FILE` writes one JSON event per inspected packet (with
`--follow`, also one for a connection that ends with a finding) and
`ips-eval score` scores them; any sensor that writes that format can be
measured the same way.


## The Rust sensor (`ipsd/`)

`ipsd/` is a Rust rewrite of the sensor, built beside the Python one and
held to it by tests. It reads the same `IPS_*` variables, writes the same
ALERT and BLOCK lines and SIEM messages, and for whole packets makes the same
block decisions (block-action rule, threshold, allowlist). How it follows
connections, proves a source and blocks is its own; see "Following
connections" and "How ipsd blocks" below.
It has not yet run on the VPS; until it has (plan Run 3), the Python sensor
is the reference.

```powershell
cd ipsd
cargo build --release                    # everything but live capture: builds anywhere
cargo build --release --features live    # + live capture: libpcap (Linux) or the Npcap SDK (Windows)
cargo test --release
cd ..
.\ipsd\target\release\ipsd replay --pcap eval-out\attack-vectors.pcap --events - --log alerts.log
.\ipsd\target\release\ipsd config --dump
python tools/ips_eval.py run --engine ipsd --pcap eval-out\evasion.pcap
```

Three commands need no network and no privileges, on any system:

| | |
|---|---|
| `ipsd replay --pcap FILE` | read a capture once and report what is in it |
| `ipsd demo --pcap demo/traffic.pcap` | play a capture into `ips_events.log`, over and over, as if it were live (`IPS_LOG_FILE` names another file); the SIEM's `run-stack` uses it |
| `ipsd match` | say which rules match: reads lines such as `{"payload": "GET /?q=1 union select 1", "port": 80}`, answers each with a list, the rule that names the alert first; the SIEM's and labctl's tests use it |

`demo/traffic.pcap` is synthetic, made by `tools/make_demo_pcap.py`.

To watch a lab target on your own computer (Docker, no administrator rights;
it reports and never blocks):

```
python tools/watch_lab.py juice-shop
```

Live, on Linux (the honeypot VPS):

```bash
sudo IPS_INTERFACE=eth0 IPS_MODE=alert IPS_FIREWALL=nftables ./ipsd/target/release/ipsd run
ipsd status                # exit code 0 working, 1 losing packets or blocks, 2 stopped or silent
ipsd list                  # what this IPS has blocked
ipsd unblock --all         # undo it
```

It does not need root. `ipsd/deploy/ipsd.service` runs it as its own user
with only `CAP_NET_RAW` (block mode also needs `CAP_NET_ADMIN`; the file says
where); `ipsd/Dockerfile` runs it as its own user in a container (`docker build -f ipsd/Dockerfile -t ipsd .` from this
directory; the run command is at the top of the file). Both start in alert
mode and use the nftables backend.

### Following connections

The Python sensor looks at one packet at a time, and so misses a keyword that
is cut in two. `ipsd run` searches every packet the same way, and then what
the connection adds:

- **Bytes on both sides of a cut are searched together**, in the order of the
  stream, whatever order they arrive in. Nothing is joined across missing
  bytes.
- **A chunked HTTP body is searched without the chunk sizes** in it.
- **One packet is one event at most.** A keyword cut in two is one event. A
  request with two keywords in different packets gives one for each, and both
  count towards the threshold.
- **It adds to the search of single packets and never skips it.** Whatever a
  sender does to the connection, an attack that is whole in one packet is
  found as before. One exception: data inside a SYN-ACK that arrives, which
  a server ignores, is no longer captured on Ethernet.
- **It is bounded**: 20,000 connections and 32 MB over all workers, 30 seconds
  of silence. Over a limit the connection used longest ago goes, first those
  without a handshake. That can cost a split attack at that very moment, and
  a block then needs conntrack's word again.

What it does not find is a *split* keyword (one that is whole in one packet
always is) when:

- the sender pauses for more than 30 seconds between the two parts;
- more than 32 pieces or 16 KB wait behind a missing one. A sender can bring
  this about with small pieces far ahead, which a server ignores, and nothing
  more is joined on that connection until it falls silent;
- more than 1 MiB of a connection was lost, until it falls silent or a new
  one starts on its ports;
- a decoy that the server throws away, such as a segment with a bad checksum,
  takes the place of the real bytes. Overlapping pieces are read as Linux
  reads them, except where Linux had already merged some that wait;
- the cut is made by IP fragments: only the first is searched, later ones are
  counted (`fragments`);
- one part is in the SYN itself (TCP Fast Open), or a byte between the parts
  is sent as TCP urgent data, which most servers leave out; or
- an HTTP `Content-Length` that is not true hides where a chunked body starts.

A split attack that is sent again with other cuts can count twice.
A FIN does not end a connection here, only silence or a new handshake does.
HTTP fields have no names yet, because no rule can ask for one.

The health line says how many connections were followed and evicted, how many
began as TLS or SSH (`encrypted`: only what is readable can be searched), and
at how many places bytes were missing (`gaps`). `tables lost` counts how often
a worker forgot its connections because of a crash.

`ipsd replay` works like `ipsd run`; with `--no-reassembly` it works like the
Python sensor, which is how the two are compared.

### What it reports

In `ips_events.log`:

- **Every packet has one counter**: inspected, empty, other protocol,
  fragment, unparsed, dropped at the queue, or lost to a panic. Packets the
  kernel dropped are shown beside them. Queue, kernel and panic losses raise
  `NOT INSPECTED: n packet(s)` within 5 seconds.
- **`Health: ...` once a minute**, at the start and at the end: mode,
  interface, rules and their hash, all the counters. The same facts go to
  `<log file>.health`, which `ipsd status` reads.
- **At most 300 ALERT lines a second.** For one source, port and set of rules
  the first 10 are written, then one line a minute says how many more there
  were. Connections with a handshake that ipsd saw, other TCP with ACK, and
  everything else each have a third of that, so a flood of forged packets
  does not push out an attack over a connection of the first kind. Where ipsd
  cannot see handshakes (see "How ipsd blocks") all real connections are of
  the second kind, and forged ACK packets can push out their lines, and the
  connections themselves from the table. What no line mentions is counted as
  `untold`, and the health line turns into a WARNING. The block threshold and
  the SIEM socket still get every hit.
- **At 512 MB the file takes no more alerts** until something rotates it;
  health lines still fit. `deploy/honeypot-vps.sh` sets that up on the VPS.
  Anywhere else, give logrotate the file (`daily`, `maxsize 200M`, `create`),
  and a container `--log-opt max-size=50m` for its copy on stdout.

If any of its threads dies the process ends with exit code 3, so the service
manager restarts it. A packet that crashes the parser or the matcher costs
that packet only.

On Linux the capture socket is receive-only: a seccomp filter refuses every
call that could send on it, and ipsd does not start if the filter cannot be
installed. In alert mode the network capabilities are dropped as well. In
block mode they are kept for the firewall tools, so there a taken-over ipsd
could still open a new raw socket.

### How ipsd blocks (`IPS_FIREWALL=nftables`)

Use this one on the VPS. ipsd owns one table, `inet ipsd`, and nothing else
in the firewall:

- **A ban drops everything from that address**, before Docker's port mapping
  and including connections already open. It ends after `IPS_BLOCK_TIMEOUT`.
  At `IPS_BLOCK_MAX` the ban closest to its end makes room.
- **The allowlist is in the kernel too**, ahead of the bans.
- **`[BLOCK] Blocked IP: x` means the kernel took it.** A failure is
  `[ERROR] Failed to block IP: x: why`, counts in the health line, and the
  source's next hit after 2 seconds tries again.
- **If something flushes the firewall**, the table and every ban are back
  within 10 seconds, with a warning in the log. The table is ipsd's alone:
  whatever you change or add in it is undone the same way, except bans. A ban
  you remove (`ipsd unblock x`) stays removed once ipsd has noticed, which
  takes up to 10 seconds; flush the firewall before that and it comes back.
  Until then ipsd does not ban that address again either.
  A ban you add with `nft` yourself is lost at the next repair.
- **Bans survive a restart of ipsd, not a reboot.** They also stay when you
  go back to alert mode or remove the container: run `ipsd unblock --all`
  first, or `nft delete table inet ipsd` afterwards.
- **An address you allowlist is let out at the next start** in block mode, of
  bans made with the older backends too.
- **The source must have a real connection.** ipsd sees the SYN-ACK that this
  host sends, and only a client that received it can send its number back.
  A connection that did so is proven while ipsd follows it, also when the
  client resets it right behind the attack. After 30 seconds of silence, when
  the table was full, or for a connection older than ipsd, it asks conntrack
  about that exact connection instead. So a client that waits that long and
  then attacks and resets is only logged. No answer means no block, and block mode does not start if conntrack does not work, so
  `IPS_CONNTRACK_CHECK=auto` means `on` here, with every Linux backend. The
  kernel must be tracking connections: this backend makes it, with the others
  some rule of yours has to (ufw's do).
- **It always asks conntrack where others could send through this host**: on
  `any`, on a port of a bridge or bond, on an interface with VLANs or macvlan
  guests on it, for IPv6 on a host that forwards it, for an address that no
  interface has (a local route, or a guest that is routed to), on a link that
  is neither Ethernet nor loopback, and when there are so many ports that the
  kernel refuses the longer filter. Except for IPv6 and single addresses, the
  log says so. A
  guest whose macvlan was moved to its own network namespace, as Docker's
  macvlan networks do, cannot be noticed: do not use block mode beside one
  that you do not trust.
- **On Windows there is no conntrack.** A block there rests on the ACK flag
  alone, which anyone can forge.
- **A connection that was reset right behind the attack is only logged**
  (`Not blocking x`) when conntrack has to be asked. Its entry proves nothing
  then, because a forger can bring it that far without ever hearing from this
  host.
- **conntrack can be fooled from the same wire.** Someone on this host's own
  network segment, or whose traffic it forwards, can forge both sides of a
  connection and so get an address blocked. A sender elsewhere cannot. Put
  the addresses that must never be blocked in `IPS_ALLOWED_IPS`.
- **The SIEM socket carries the decision.** `blocked` in a pushed message is
  sent before the firewall has answered. The log has the result.

Moving from ipset: install `nftables`, set `IPS_FIREWALL=nftables`, restart.
Bans made with ipset keep working until they end, and `ipsd list` and
`ipsd unblock` cover every backend. The empty set and its rule in INPUT stay
until a reboot and do no harm. To go back, set `IPS_FIREWALL=ipset`,
restart, and run `nft delete table inet ipsd`.

What is tested, and how:

- `tests/test_rust_parity.py`: identical events to the Python sensor on
  every rule and a set of edge packets; following connections adds nothing to
  whole requests and finds every rule cut at every place in its keyword; and
  identical configuration and refusals for a table of environments. Skips
  when `ipsd` is not built.
- `tests/test_ipsd_live.py`: against a real kernel, in throwaway network
  namespaces -- capture, block (nftables, ipset and iptables), the next connection
  dropped, `list`, `unblock`; alert mode installs nothing; block mode
  does not start without its tools; a flushed firewall, a tool that fails or
  hangs, a restart and forged packets; attackers who reset, and attacks cut in
  two; floods, VLAN tags, IPv6 extension headers and
  fragments, with counters that add up; and blocking as an unprivileged user
  with the two capabilities. With `IPSD_FAULT_BIN` set to a build with
  `--features live,fault` it also kills each kind of thread in turn. Needs Linux and root;
  skips everywhere else, so it never touches a developer machine's
  firewall.
- `ips-eval baseline` replays every evaluation corpus through `ipsd` when it
  is built and records whether the events matched.
- `ipsd/tests/lockdown.rs`: every way to send on a real capture socket is
  refused, and what the sensor needs still works. Needs root.

When `rules.json` changes, regenerate the matcher vectors with
`python -m tools.export_matcher_vectors` and the demo capture with
`python -m tools.make_demo_pcap`.

KNOWN LIMITATIONS: IPv6 blocking is implemented (in every backend) but the namespace test skips it where the kernel has no
IPv6, as the development container's did. Windows live capture builds
against the Npcap SDK and has not been run; Windows blocking (netsh) is
ported but untested. The systemd unit has run in a systemd container, with
the settings of `deploy/honeypot-vps.sh`, not on a VPS.

KNOWN DIFFERENCE: the Python sensor inspects a payload only when scapy
leaves it undissected (`Raw`). On a port where scapy has a dissector (DNS,
SMB, NTP, ...) and the bytes parse as that protocol, Python skips it and
`ipsd` inspects it. No port in `rules.json` is affected today.
Following connections is in `ipsd` alone: it finds split attacks that Python
misses. So are counting, alert folding, health lines and the receive-only
socket, which change nothing about detection.

Only `ipsd` captures VLAN-tagged frames, IPv6 packets with extension headers
and later fragments; the Python sensor's filter leaves them out.

Rules are not compiled for 443, 636 and 8443, where the payload is normally
encrypted and a match is chance. On 22 only the banner rules (`SSH-...`)
remain. If something speaks plain HTTP on 443, as the honeypot does, say so
with `IPS_EXTRA_PORTS=443:80`; the VPS deploy script does.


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
| `ips-sniffer` | live capture (usually needs Administrator/root — see below) |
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
on Windows; elsewhere the address joins an `ipset` behind one DROP rule, inserted first so it lands ahead of ufw's ACCEPT rules. **The Windows rule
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

### Blocking on Linux (the honeypot VPS)

| Variable | Default | What it does |
| --- | --- | --- |
| `IPS_ALLOWED_IPS` | loopback | Addresses or CIDR networks never blocked (`203.0.113.7,198.51.100.0/24`). A malformed entry refuses to start. |
| `IPS_FIREWALL` | `ipset` | `iptables`: one DROP rule per address (`ip6tables` for IPv6), permanent until `tools/unblock.py`. `ipset`: addresses go into the `ips-block` / `ips-block6` sets behind one DROP rule each, expire after `IPS_BLOCK_TIMEOUT` seconds (86400) and are capped at `IPS_BLOCK_MAX` (65536). Needs the `ipset` package. `nftables`: ipsd only, see "How ipsd blocks"; the Python sensor refuses to block with it. |
| `IPS_CONNTRACK_CHECK` | `auto` | Before blocking, ask conntrack whether the source completed a TCP handshake with this host. `auto` checks when `conntrack` is installed, `on` refuses to block without it, `off` skips it. ipsd treats `auto` as `on`, and does not need to ask about a handshake it saw itself. |
| `IPS_DECODE_PAYLOADS` | `1` | Also match the payload percent-decoded once, as the SIEM does. `0` matches raw bytes only. |

Only TCP with ACK set and SYN clear can lead to a block; a match on a bare
SYN or on UDP is logged and sent to the SIEM but never blocked, because its
source address proves nothing. Anyone can set those flags too: it is the
handshake check on top that proves the source, and with `off` there is none.

On the VPS put your admin IP in `IPS_ALLOWED_IPS`. With ipsd: `apt install
conntrack nftables` and `IPS_FIREWALL=nftables`. With the Python sensor: `apt
install conntrack ipset` and the default `IPS_FIREWALL=ipset`. Block mode
refuses the uncapped iptables backend on a live interface.

### Finding the interface name

`IPS_INTERFACE` defaults to `lo`, which is not a Windows interface name:

```powershell
python -c "from scapy.all import conf; conf.ifaces.show()"
```

### Undoing blocks

```powershell
python tools/unblock.py --list             # what this IPS has blocked
python tools/unblock.py 198.51.100.4       # remove one
python tools/unblock.py --all              # remove every rule it installed
python tools/unblock.py --all --dry-run    # print the commands only
```

This tool knows ipset, iptables and netsh. Blocks that ipsd made in its
nftables table are shown by `ipsd list` and removed by `ipsd unblock`.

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
