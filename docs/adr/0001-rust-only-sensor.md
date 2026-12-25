# One sensor, in Rust, and live only on Linux

The sensor began in Python, and `ipsd` was built beside it in Rust and held to
the same results by tests. Two sensors meant that every change was made twice
and that neither could be read alone. `ipsd` is now the only one: it does
what the Python sensor did on Linux, follows connections, proves a source before
it bans, and inspects a payload more than ten times as fast. The last version with
both is the git tag `python-final`.

## Considered options

- **Keep Python as the reference.** It had become the weaker of the two, and
  most of the work went into keeping them equal.
- **Live capture and blocking on Windows.** Dropped with it. A Windows firewall
  rule stays after a reboot, there is no conntrack to prove a source with, and
  nobody ran it. On a Windows computer `ipsd` runs in a Linux container beside
  the target it watches (`tools/watch_lab.py`), which is the same program as on
  the server.

## Consequences

- The sensor's own web dashboard and the traffic simulator are gone. The SIEM
  has the dashboard, and `ipsd demo` plays the traffic.
- Some spellings that Python accepted stop `ipsd` at the start, with a message:
  in `IPS_ALLOWED_IPS` a host mask (`/0.0.0.255`; write `/24`) or an IPv6 zone
  (`fe80::1%eth0`), and `_` inside a number.
- Python remains for the tools and for the tests that need a network. The
  sensor does not need it.
- `Configurations/rules.json` keeps its place and format, because the SIEM
  repository writes it.
