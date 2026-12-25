# Operating ipsd

What `ipsd` sees, says and does on a live interface, and where its limits are.
The [README](../README.md) says how to start it.

- [Which traffic it inspects](#which-traffic-it-inspects)
- [Following connections](#following-connections)
- [What it reports](#what-it-reports)
- [How it blocks](#how-it-blocks)
- [Not tested yet](#not-tested-yet)

## Which traffic it inspects

TCP and UDP to a port that some rule names, IPv4 and IPv6, VLAN-tagged frames
included. The start banner lists the ports as "Monitoring ports".

Rules are not compiled for 443, 636 and 8443, where the payload is normally
encrypted and a match is chance. On 22 only the banner rules (`SSH-...`)
remain. If something speaks plain HTTP on 443, as the honeypot does, say so
with `IPS_EXTRA_PORTS=443:80`; the VPS deploy script does.

Only TCP with ACK set and SYN clear can lead to a block. A match on a bare SYN
or on UDP is logged and sent to the SIEM but never blocked, because its source
address proves nothing. Anyone can set those flags too: it is the handshake
check on top that proves the source.

## Following connections

A sensor that looks at one packet at a time misses a pattern that is cut in
two. `ipsd` searches every packet by itself, and then what the connection
adds:

- **Bytes on both sides of a cut are searched together**, in the order of the
  stream, whatever order they arrive in. Nothing is joined across missing
  bytes.
- **A chunked HTTP body is searched without the chunk sizes** in it.
- **One packet is one detection at most.** A pattern cut in two is one. A
  request with two patterns in different packets gives one for each, and both
  count towards the threshold.
- **It adds to the search of single packets and never skips it.** Whatever a
  sender does to the connection, an attack that is whole in one packet is
  found as before. One exception: data inside a SYN-ACK that arrives, which
  a server ignores, is no longer captured on Ethernet.
- **It is bounded**: 20,000 connections and 32 MB over all workers, 30 seconds
  of silence. Over a limit the connection used longest ago goes, first those
  without a handshake. That can cost a split attack at that very moment, and
  a block then needs conntrack's word again.

What it does not find is a *split* pattern (one that is whole in one packet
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

`ipsd replay` works the same way on a capture file.

## What it reports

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
  cannot see handshakes (see "How it blocks") all real connections are of
  the second kind, and forged ACK packets can push out their lines, and the
  connections themselves from the table. What no line mentions is counted as
  `untold`, and the health line turns into a WARNING. The block threshold and
  the SIEM socket still get every detection.
- **At 512 MB the file takes no more alerts** until something rotates it;
  health lines still fit. The SIEM's `deploy/honeypot-vps.sh` sets that up on
  the VPS. Anywhere else, give logrotate the file (`daily`, `maxsize 200M`,
  `create`), and a container `--log-opt max-size=50m` for its copy on stdout.

If `ipsd run` refuses to start it says why, and ends with exit code 1 for a
setting or a rules file that cannot be right, or 2 for the interface, the
rights or the firewall. If any of its threads dies it ends with 3, so the
service manager restarts it. A packet that crashes the parser or the matcher
costs that packet only.

The capture socket is receive-only: a seccomp filter refuses every
call that could send on it, and ipsd does not start if the filter cannot be
installed. In alert mode the network capabilities are dropped as well. In
block mode they are kept for the firewall tools, so there a taken-over ipsd
could still open a new raw socket.

## How it blocks

`IPS_FIREWALL` picks the backend. Use `nftables` on a server; what follows is
about that one unless it says otherwise. ipsd owns one table, `inet ipsd`, and
nothing else in the firewall:

- **A ban drops everything from that address**, before Docker's port mapping
  and including connections already open. It ends after `IPS_BLOCK_TIMEOUT`.
  At `IPS_BLOCK_MAX` the ban closest to its end makes room.
- **The allowlist is in the kernel too**, ahead of the bans.
- **`[BLOCK] Blocked IP: x` means the kernel took it.** A failure is
  `[ERROR] Failed to block IP: x: why`, counts in the health line, and the
  source's next detection after 2 seconds tries again.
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
  then attacks and resets is only logged. No answer means no block, and block
  mode does not start if conntrack does not work. The kernel must be tracking
  connections: this backend makes it, with the others some rule of yours has to
  (ufw's do).
- **It always asks conntrack where others could send through this host**: on
  `any`, on a port of a bridge or bond, on an interface with VLANs or macvlan
  guests on it, for IPv6 on a host that forwards it, for an address that no
  interface has (a local route, or a guest that is routed to), on a link that
  is neither Ethernet nor loopback, and when there are so many ports that the
  kernel refuses the longer filter. Except for IPv6 and single addresses, the
  log says so. A guest whose macvlan was moved to its own network namespace, as
  Docker's macvlan networks do, cannot be noticed: do not use block mode beside
  one that you do not trust.
- **A connection that was reset right behind the attack is only logged**
  (`Not blocking x`) when conntrack has to be asked. Its entry proves nothing
  then, because a forger can bring it that far without ever hearing from this
  host.
- **conntrack can be fooled from the same wire.** Someone on this host's own
  network segment, or whose traffic it forwards, can forge both sides of a
  connection and so get an address blocked. A sender elsewhere cannot. Put
  the addresses that must never be blocked in `IPS_ALLOWED_IPS`.
- **At most 50,000 sources are counted at once.** In a flood of made-up
  addresses, one that attacks slowly can be forgotten between two detections
  and not banned.
- **The SIEM socket carries the decision.** `blocked` in a pushed message is
  sent before the firewall has answered. The log has the result.

Moving from ipset: install `nftables`, set `IPS_FIREWALL=nftables`, restart.
Bans made with ipset keep working until they end, and `ipsd list` and
`ipsd unblock` cover every backend. The empty set and its rule in INPUT stay
until a reboot and do no harm. To go back, set `IPS_FIREWALL=ipset`,
restart, and run `nft delete table inet ipsd`.

### The older backends

- `ipset`: addresses go into the `ips-block` and `ips-block6` sets behind one
  DROP rule each, end after `IPS_BLOCK_TIMEOUT` and are capped at
  `IPS_BLOCK_MAX`. Needs `ipset`.
- `iptables`: one DROP rule for each address, with no end and no cap. Block
  mode refuses it on a live interface.

Both insert their rule first in INPUT, ahead of ufw's ACCEPT rules.

## Not tested yet

- A real VPS. The systemd unit has run in a systemd container, with the
  settings of the SIEM's `deploy/honeypot-vps.sh`.
- A reboot, and an ARM machine.
- Blocking IPv6 against a real kernel: that test skips where the kernel has no
  IPv6, as the development container's did.
