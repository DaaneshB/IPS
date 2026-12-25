# IPS

A signature-based intrusion prevention sensor. It reads the traffic of one
network interface, compares every payload with a list of known attack patterns,
writes down what it finds and, if you tell it to, bans the sender in the
firewall.

The sensor is one Rust program, `ipsd`. It runs on its own; if a SIEM is
listening ([DaaneshB/SIEM](https://github.com/DaaneshB/SIEM)), it also sends
each detection there.

```
packet ─► payload ─► which rules match? ─► ALERT line ─► 5 detections in 60 s ─► ban
                     (Configurations/      (ips_events.log,  (block mode only,
                      rules.json)           SIEM socket)      proven senders only)
```

New here? Try it, then read the [glossary](GLOSSARY.md) and the
[map of the code](#map-of-the-code).

## Try it

You need [Rust](https://rustup.rs), on any system, and no administrator rights.
The first build downloads its libraries; after that it needs no network.

```bash
cd ipsd
cargo build --release
cd ..
./ipsd/target/release/ipsd replay --pcap demo/traffic.pcap --log -
```

That reads a recorded, made-up capture and prints one line for each attack in
it. (On Windows, `.\ipsd\target\release\ipsd`.) Below, `ipsd` stands for that
program, run from this folder, where it finds the rules. Elsewhere, add
`--rules FILE` to `replay`, `match`, `demo`, `config` and `run`.

| Command | What it does |
|---|---|
| `ipsd replay --pcap FILE` | read a capture once and report what is in it |
| `ipsd match` | say which rules match: reads lines such as `{"payload": "GET /?q=1 union select 1", "port": 80}`, answers each with a list, the rule that names the alert first |
| `ipsd demo --pcap demo/traffic.pcap` | play a capture into `ips_events.log`, over and over, as if it were live; the SIEM's `run-stack` uses it |
| `ipsd config --dump` | show the settings it would run with, or why it refuses them |
| `ipsd run` | watch an interface (Linux) |
| `ipsd status` | how the running sensor is doing: exit code 0 working, 1 losing packets, log lines, alerts or bans, 2 stopped or silent |
| `ipsd list`, `ipsd unblock` | show and remove its bans |

## Watch real traffic

**A lab target on your own computer**, with Docker. It reports and never
blocks. The targets come from [`labctl`](https://github.com/DaaneshB/CLI_lab):

```bash
labctl up juice-shop
python tools/watch_lab.py juice-shop
```

**A Linux server.** Live capture is Linux only and is a feature of the build:

```bash
sudo apt install libpcap-dev nftables conntrack
cd ipsd
cargo build --release --features live
cd ..
sudo IPS_INTERFACE=eth0 IPS_MODE=alert IPS_FIREWALL=nftables ./ipsd/target/release/ipsd run
```

It does not need root: `ipsd/deploy/ipsd.service` runs it as a user of its own
with only `CAP_NET_RAW`; to ban it also needs `CAP_NET_ADMIN`. `ipsd/Dockerfile`
runs it in a container, with both. Both start in alert mode, where `ipsd` gives
its capabilities up once it is watching, and each file says at the top how to
use it.

**Before you switch to `IPS_MODE=block`**, watch the alerts for a day. Alert
mode does not say whom it would have banned: look for ordinary senders with 5
alerts within 60 seconds. Then, on anything but loopback, block mode starts
only with `IPS_CONFIRM_BLOCK=1` and an address in `IPS_ALLOWED_IPS`. Put your
own there, the gateway's and the DNS resolver's: a false positive on one of
those cuts the machine off. `ipsd unblock --all` lifts every ban.

[docs/OPERATING.md](docs/OPERATING.md) has the rest: what it can and cannot
see, what the log lines mean, how a ban works.

## Settings

Environment variables, read once at the start. One that cannot be right stops
`ipsd` with a message that names it.

| Variable | Default | |
|---|---|---|
| `IPS_INTERFACE` | `lo` | what to watch |
| `IPS_MODE` | `alert` | `alert` only reports, `block` also bans |
| `IPS_CONFIRM_BLOCK` | | `1` allows block mode on an interface other than loopback |
| `IPS_ALLOWED_IPS` | loopback | addresses and networks never banned: `203.0.113.7,198.51.100.0/24`. The address in `SSH_CLIENT` is added if that is set, but does not count as one you named |
| `IPS_EXTRA_PORTS` | | ports to inspect that no rule names: `3000` as if it were 80, `5433:5432` as if it were 5432 |
| `IPS_LOG_FILE` | `ips_events.log` | |
| `IPS_HEARTBEAT_SECONDS` | `10` | how often the terminal shows the counters; `0` never |
| `IPS_FIREWALL` | `ipset` | how to ban: `nftables` (use this one), `ipset` or `iptables` (loopback only) |
| `IPS_BLOCK_TIMEOUT` | `86400` | seconds until a ban ends |
| `IPS_BLOCK_MAX` | `65536` | bans at one time |
| `IPS_CONNTRACK_CHECK` | `auto` | before a ban, ask the kernel about a connection whose handshake `ipsd` did not see. `auto` and `on` are the same; `off` trusts the packet, which anyone can forge |
| `IPS_DECODE_PAYLOADS` | `1` | also search the payload percent-decoded once; `0` only as sent |
| `IPS_NUM_WORKERS` | `1` | threads that inspect |
| `IPS_QUEUE_MAXSIZE` | `10000` | packets that may wait before new ones are dropped, and counted |
| `IPS_SIEM_EMIT` | `1` | `0` sends nothing to the SIEM |
| `SOC_INGEST_HOST`, `SOC_INGEST_PORT` | `127.0.0.1`, `5140` | where the SIEM listens |

## Map of the code

| | |
|---|---|
| `ipsd/src/` | the sensor. [`lib.rs`](ipsd/src/lib.rs) lists the modules in the order a packet meets them; `main.rs` is the command line and `live.rs` is `ipsd run` |
| `ipsd/tests/` | tests of the built program and of the shipped rules |
| `Configurations/rules.json` | the rules. **Generated** from `rules/*.yml` in the SIEM repository; never edit it here |
| `demo/traffic.pcap` | the demo's capture, made up |
| `tools/` | Python helpers: watch a lab target, write the captures, measure detection |
| `tests/` | tests in Python: `test_ipsd_live.py` runs `ipsd` against a real kernel |
| `docs/` | [operating it](docs/OPERATING.md), [measured detection](docs/EVAL_BASELINE.md), [decisions](docs/adr/) |

`ips_events.log` and the messages to the SIEM are read by programs in the SIEM
repository. Their format is a contract: change it there first.

## Work on it

```bash
cd ipsd
cargo test --release
cargo clippy --all-targets --release -- -D warnings
cargo fmt --check
cargo build --release
cd ..

python -m venv .venv
. .venv/bin/activate      # Windows: .venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
```

On Linux with `libpcap-dev`, add `--features live` to `cargo test`,
`cargo clippy` and `cargo build`: without it the code of live capture is not
built.

The tests against a real kernel skip unless they run as root on Linux with an
`ipsd` built with `--features live`. They use throwaway network namespaces and
never touch the computer's own firewall. `.github/workflows/ci.yml` has the
commands.

After `rules.json` changes, run `python -m tools.make_demo_pcap`, and
`ips-eval baseline`, which needs the SIEM repository in the folder above this
one: it replays seven made-up collections of attacks and ordinary requests and
writes how many were flagged to
[docs/EVAL_BASELINE.md](docs/EVAL_BASELINE.md). With the SIEM there, a test fails
until the numbers belong to the current rules; without it, as in this
repository's CI, that test skips.
