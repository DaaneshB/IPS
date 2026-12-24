
import ipaddress
import json
import math
import os

# Npcap exposes loopback capture as a device name, not as a listed adapter.
# Named once so the fallbacks and the preflight check cannot disagree.
LOOPBACK_DEVICE = r"\Device\NPF_Loopback"

#: The platform, as a patchable seam.
#:
#: Tests used to simulate Windows with `monkeypatch.setattr(os, "name", "nt")`,
#: which patches the real module process-wide. Two things went wrong with
#: that: `import scapy.all` dies with `ModuleNotFoundError: No module named
#: 'nt'` (scapy imports a module named by `os.name`), which a blanket
#: `except` swallowed so the tests silently exercised the wrong branch; and
#: `pathlib` then resolves to `WindowsPath`, which crashed the test runner
#: itself from inside pytest's own teardown. A module constant is patchable
#: without either consequence.
_PLATFORM = os.name


def _default_interface():
    """A capture interface that exists on this machine.

    The default used to be the literal "lo", which is a Linux name. On
    Windows there is no interface called that, so the out-of-the-box run
    failed inside scapy with an error about an unknown device -- and the fix
    required knowing to call `get_windows_if_list()` first. An interface name
    is discoverable, so discover it.

    Loopback is preferred deliberately. It is where the lab targets listen,
    it carries no traffic belonging to anyone else, and blocking a loopback
    source cannot cut the machine off the network. Point IPS_INTERFACE at a
    real adapter when you want real traffic.
    """
    override = os.environ.get("IPS_INTERFACE")
    if override:
        return override

    if _PLATFORM != "nt":
        return "lo"

    # scapy's own loopback name first. On a current Npcap this is
    # "\\Device\\NPF_Loopback", and it is the only name that actually
    # captures.
    #
    # The previous order looked for "Npcap Loopback Adapter", then for any
    # interface whose name contained "loopback". On this machine that second
    # rule matched "Loopback Pseudo-Interface 1" -- a Windows pseudo-adapter
    # that Npcap cannot capture on at all. The sniffer bound to it, captured
    # nothing, and exited reporting a clean shutdown. The separate adapter
    # those two literals name has not been how Npcap exposes loopback for
    # several major versions; conf.loopback_name is the supported accessor
    # and resolves correctly on every version that has one.
    try:
        from scapy.all import conf
        name = getattr(conf, "loopback_name", None)
        if name:
            return name
    except Exception:
        pass  # fall through to enumeration

    try:
        from scapy.arch.windows import get_windows_if_list
    except Exception:
        # scapy absent or unimportable: hand back the conventional Npcap
        # loopback device and let the sniffer report the real error.
        return LOOPBACK_DEVICE

    try:
        interfaces = get_windows_if_list()
    except Exception:
        return LOOPBACK_DEVICE

    names = [i.get("name", "") for i in interfaces]
    for wanted in ("Npcap Loopback Adapter", "Adapter for loopback traffic capture"):
        if wanted in names:
            return wanted
    # Deliberately NOT a substring match on "loopback" any more -- see above.
    # No capturable loopback adapter: fall back to the first interface that
    # has an address and say so at startup.
    for interface in interfaces:
        if interface.get("ips") and interface.get("name"):
            return interface["name"]
    return names[0] if names else LOOPBACK_DEVICE


INTERFACE = _default_interface()


def available_interfaces():
    """Capturable interface names on this machine, for error messages.

    `get_windows_if_list()` lists adapters, and the loopback *device* is not
    one of them -- so a list built from it alone omits the one name the
    default resolves to. The preflight check compares INTERFACE against this
    list and refuses to start on a miss, which would have turned a correct
    default into "that interface does not exist". scapy's loopback name is
    added explicitly for that reason.
    """
    try:
        if _PLATFORM == "nt":
            from scapy.arch.windows import get_windows_if_list
            names = [i.get("name", "") for i in get_windows_if_list() if i.get("name")]
            try:
                from scapy.all import conf
                loopback = getattr(conf, "loopback_name", None) or LOOPBACK_DEVICE
            except Exception:
                loopback = LOOPBACK_DEVICE
            if loopback not in names:
                names.append(loopback)
            return names
        from scapy.arch import get_if_list
        return list(get_if_list())
    except Exception:
        return []


#: Names that contain "loopback" but cannot be captured on.
#:
#: `Loopback Pseudo-Interface 1` is Windows' own pseudo-adapter. Npcap does
#: not capture on it -- loopback traffic arrives via `\Device\NPF_Loopback`.
#: `Microsoft KM-TEST Loopback Adapter` is a virtual NIC that carries no
#: 127.0.0.1 traffic at all; scapy falls back to that name when Npcap is
#: absent, so trusting it means binding to an adapter that will never
#: deliver anything.
#:
#: Both used to pass `is_loopback_interface`, which meant they were treated
#: as safe for block mode and printed as "(loopback)" in the banner while
#: capturing nothing.
_UNCAPTURABLE_LOOPBACK_NAMES = (
    "loopback pseudo-interface",
    "km-test loopback",
)


def is_capturable_loopback(name):
    """True only for a loopback interface packets actually arrive on."""
    if not name:
        return False
    lowered = name.lower()
    if any(bad in lowered for bad in _UNCAPTURABLE_LOOPBACK_NAMES):
        return False
    return name == "lo" or "loopback" in lowered


def is_loopback_interface(name):
    """Whether blocking on this interface is safe from self-lockout.

    Deliberately broader than `is_capturable_loopback`: the question here is
    "could a firewall rule from this capture cut the machine off", and the
    answer for every loopback-ish name is no. A name that cannot capture is
    a separate problem, reported separately -- conflating the two would mean
    a wrong answer to one of the two questions whichever way it went.
    """
    return bool(name) and (name == "lo" or "loopback" in name.lower())
LOG_FILE = os.path.abspath(os.environ.get("IPS_LOG_FILE", "ips_events.log"))
BLOCKED_IPS = set()

# Response mode: "block" installs firewall rules, "alert" only logs detections.
#
# Environment-configurable, and that is not cosmetic. On Windows a block is a
# `netsh advfirewall` rule that persists across reboots, so the first live
# capture on a real interface can leave permanent inbound-block rules against
# whatever tripped a signature -- a gateway, a DNS resolver, a CDN edge. The
# mode was reachable only by editing this file, which meant the safe way to
# start was also the inconvenient way.
#
# Start in "alert" and watch what it would have blocked before switching.
_MODE_CHOICES = ("block", "alert")
MODE = os.environ.get("IPS_MODE", "alert").strip().lower()
if MODE not in _MODE_CHOICES:
    raise ValueError(
        f"IPS_MODE={MODE!r} is not one of {_MODE_CHOICES}. "
        f"Refusing to start rather than guessing which response you meant."
    )

# Blocking on a real adapter is the one combination that can take the machine
# off the network, so it cannot be reached by accident. On loopback, block
# away: nothing there belongs to anyone else.
#
# This is a guard, not a change of default. The IPS still prevents; it just
# will not start preventing on live traffic because someone ran it with no
# arguments to see what happened.
REQUIRE_BLOCK_CONFIRMATION = (
    MODE == "block"
    and not is_loopback_interface(INTERFACE)
    and os.environ.get("IPS_CONFIRM_BLOCK", "").strip() not in ("1", "yes", "true")
)

# Sliding-window blocking threshold: block a source after THRESHOLD_COUNT
# detections within THRESHOLD_WINDOW_SECONDS, to reduce false-positive blocking.
THRESHOLD_COUNT = 5
THRESHOLD_WINDOW_SECONDS = 60

# Source IPs that are never blocked (e.g. trusted scanners, gateways).
#
# Comma-separated in IPS_ALLOWED_IPS. Worth populating before any live run:
# the allowlist is what stops a false positive on your own default gateway or
# resolver from cutting the machine's connectivity, and it was previously
# only settable by editing this file.
#: Loopback is always allowlisted. Blocking 127.0.0.1 is never a correct
#: response -- it is the IPS firewalling the machine away from itself, and on
#: a loopback capture it is the *most likely* source address to trip a rule.
_NEVER_BLOCK = {"127.0.0.1", "::1", "localhost"}

#: The operator's addresses, as named in IPS_ALLOWED_IPS.
OPERATOR_ALLOWED_IPS = {
    entry.strip()
    for entry in os.environ.get("IPS_ALLOWED_IPS", "").split(",")
    if entry.strip()
}


def _ssh_peer() -> set:
    """The address of the SSH session this sensor was started from, if any.

    Starting the IPS over SSH and then being firewalled off by it is the most
    likely way to lose a remote box, so that address is allowlisted when
    `SSH_CLIENT` is set. sudo and systemd drop it, which is why block mode on
    a live interface also requires IPS_ALLOWED_IPS.
    `SSH_CLIENT` is "<peer ip> <peer port> <local port>".
    """
    raw = os.environ.get("SSH_CLIENT", "").split()
    if not raw:
        return set()
    try:
        return {str(ipaddress.ip_address(raw[0]))}
    except ValueError:
        return set()


SSH_PEER_IPS = _ssh_peer()

ALLOWED_IPS = _NEVER_BLOCK | OPERATOR_ALLOWED_IPS | SSH_PEER_IPS


def _allowed_networks(entries) -> list:
    """Every allowlist entry as a network; a bare address is a /32 or /128.

    Membership used to be `src_ip in ALLOWED_IPS`, an exact string match, so
    `IPS_ALLOWED_IPS=198.51.100.0/24` protected nothing -- the entry was
    accepted, printed in the startup banner, and never matched an address.
    An entry that is not an address or network now refuses to start rather
    than silently protecting nothing.
    """
    nets = [ipaddress.ip_network("127.0.0.0/8"), ipaddress.ip_network("::1/128")]
    for entry in entries:
        if entry == "localhost":
            continue
        try:
            net = ipaddress.ip_network(entry, strict=False)
            # ::ffff:192.0.2.0/120 names the IPv4 network 192.0.2.0/24, and
            # IPv4 packets carry IPv4 addresses.
            mapped = getattr(net.network_address, "ipv4_mapped", None)
            if mapped is not None and net.prefixlen >= 96:
                net = ipaddress.ip_network(f"{mapped}/{net.prefixlen - 96}")
            nets.append(net)
        except ValueError:
            raise ValueError(
                f"IPS_ALLOWED_IPS entry {entry!r} is not an IP address or "
                f"CIDR network. Refusing to start with an allowlist that "
                f"would not protect what it names."
            ) from None
    return nets


ALLOWED_NETS = _allowed_networks(ALLOWED_IPS)


def is_allowed(ip: str) -> bool:
    """True when `ip` falls inside any allowlist entry."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address in net for net in ALLOWED_NETS)

# Seconds between "still sniffing" heartbeat lines. 0 disables them.
#
# A sensor watching a quiet interface and a sensor that has silently died
# produce identical output -- nothing. That is how `timeout: 0` survived for
# so long: it printed a clean shutdown summary and no line in between ever
# contradicted it. With a heartbeat, silence means something is wrong.
def _env_int(name: str, default: int, minimum: int) -> int:
    """An integer setting, refused below `minimum` rather than misbehaving.

    IPS_NUM_WORKERS=0 started no workers, so every packet was queued and
    none inspected; IPS_QUEUE_MAXSIZE=0 made the "bounded" queue unbounded.
    """
    raw = os.environ.get(name, str(default))
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name}={raw!r} is not an integer") from None
    if value < minimum:
        raise ValueError(f"{name}={value} must be at least {minimum}")
    return value


def _env_seconds(name: str, default: float) -> float:
    raw = os.environ.get(name, str(default))
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{name}={raw!r} is not a number") from None
    if not math.isfinite(value) or value < 0:
        raise ValueError(f"{name}={raw!r} must be a finite number >= 0")
    return value


HEARTBEAT_SECONDS = _env_seconds("IPS_HEARTBEAT_SECONDS", 10)

# ipset and nftables only: seconds a block lasts, and the most addresses held.
BLOCK_TIMEOUT_SECONDS = _env_int("IPS_BLOCK_TIMEOUT", 86400, minimum=1)
_MAX_BLOCK_TIMEOUT = 2147483  # the longest that ipset takes: 24 days
if BLOCK_TIMEOUT_SECONDS > _MAX_BLOCK_TIMEOUT:
    raise ValueError(f"IPS_BLOCK_TIMEOUT={BLOCK_TIMEOUT_SECONDS} must be at most {_MAX_BLOCK_TIMEOUT}")
BLOCK_MAX = _env_int("IPS_BLOCK_MAX", 65536, minimum=1)

# Before blocking on Linux, ask conntrack whether the source ever completed a
# TCP handshake with this host. The packet-level ACK check in the sniffer is
# evidence; a conntrack entry past SYN is proof a spoofer cannot forge.
#   auto  check when `conntrack` is installed; warn once and skip if not
#   on    refuse to block when the check cannot run
#   off   do not check
_CONNTRACK_CHOICES = ("auto", "on", "off")
CONNTRACK_CHECK = os.environ.get("IPS_CONNTRACK_CHECK", "auto").strip().lower()
if CONNTRACK_CHECK not in _CONNTRACK_CHOICES:
    raise ValueError(f"IPS_CONNTRACK_CHECK={CONNTRACK_CHECK!r} is not one of {_CONNTRACK_CHOICES}")

# Match the percent-decoded payload as well as the raw bytes. On by default.
#
# Measured with the IPS matcher over the SIEM repo's samples/benign*.log and
# the rule test vectors in socd/vectors.json (port 80):
#   raw only:      benign.log 0.00%, benign-holdout.log 0.00%, 47/60 attack vectors
#   raw + decoded: benign.log 0.00%, benign-holdout.log 3.44%, 58/60 attack vectors
# The 3.44% is search queries and doc titles containing `javascript:`,
# `union all select` and `<script` -- the same residual the SIEM's evaluator
# already reports, because it decodes the same way. Raw-only scored 0% by
# never seeing encoded requests at all, attacks included. IPS_DECODE_PAYLOADS=0
# turns it off.
DECODE_PAYLOADS = os.environ.get("IPS_DECODE_PAYLOADS", "1") != "0"

# How a block is installed on Linux. Ignored on Windows (netsh).
#
#   iptables  one DROP rule per address, inserted at the top of INPUT
#             (ip6tables for IPv6). Permanent until tools/unblock.py.
#   ipset     one DROP rule matching a set; addresses go into the set with a
#             timeout and the set has a size cap, so a spray of sources
#             cannot grow the ruleset without bound and a false positive
#             expires on its own. Needs the `ipset` package.
#   nftables  ipsd only: a table of its own that also holds the allowlist and
#             is put back when something removes it. This sensor accepts the
#             value, because both read the same settings, and refuses to
#             block with it (sniffer._preflight).
#
# ipset is the default: on an internet-facing box a backend whose rules never
# expire and have no cap grows by thousands of permanent rules a day, and
# every packet walks the chain. iptables stays available for loopback tests
# and hosts without ipset; block mode on a live interface refuses it (see
# UNCAPPED_LIVE_BLOCKING below).
_FIREWALL_CHOICES = ("iptables", "ipset", "nftables")
FIREWALL_BACKEND = os.environ.get("IPS_FIREWALL", "ipset").strip().lower()
if FIREWALL_BACKEND not in _FIREWALL_CHOICES:
    raise ValueError(f"IPS_FIREWALL={FIREWALL_BACKEND!r} is not one of {_FIREWALL_CHOICES}")

# Block mode on a live interface: settings that would let the IPS lock out
# its operator or grow the firewall without bound. sniffer._preflight refuses
# to start on either.
#
# No allowlist: the operator's own address is then blockable, and on a VPS
# that is the address every admin session and SIEM pull comes from.
BLOCK_WITHOUT_ALLOWLIST = (
    MODE == "block"
    and not is_loopback_interface(INTERFACE)
    and not OPERATOR_ALLOWED_IPS
)
# iptables on Linux: one permanent rule per address, no timeout, no cap.
UNCAPPED_LIVE_BLOCKING = (
    MODE == "block"
    and _PLATFORM != "nt"
    and FIREWALL_BACKEND == "iptables"
    and not is_loopback_interface(INTERFACE)
)
# nftables is ipsd's; on Windows the setting is ignored and netsh is used.
IPSD_ONLY_FIREWALL = (
    MODE == "block"
    and _PLATFORM != "nt"
    and FIREWALL_BACKEND == "nftables"
)

# Packet-inspection worker pool and bounded hand-off queue.
NUM_WORKERS = _env_int("IPS_NUM_WORKERS", 1, minimum=1)
QUEUE_MAXSIZE = _env_int("IPS_QUEUE_MAXSIZE", 10000, minimum=1)

# Performance configuration for packet inspection pipeline
PACKET_PROCESSING_CONFIG = {
    "store_packets": False,  # Optimize memory by not storing packets

    # None, not 0. This said `"timeout": 0,  # Continuous monitoring` and the
    # comment was the exact opposite of what the value does: scapy computes
    # `stoptime = now + timeout` whenever timeout is not None, so 0 means
    # "stop immediately". Live capture ran for about ten milliseconds,
    # processed zero packets, and printed a tidy shutdown summary -- on every
    # platform, every interface, for as long as this line has existed. Only
    # None means run until stopped.
    "timeout": None,
}

# The SIEM collector's port. A typo here used to turn the feed off without a
# word, which looks the same as a quiet network.
if os.environ.get("IPS_SIEM_EMIT", "1") != "0":
    _ingest_port = os.environ.get("SOC_INGEST_PORT", "5140")
    if not (_ingest_port.isascii() and _ingest_port.isdigit() and 1 <= int(_ingest_port) <= 65535):
        raise ValueError(
            f"SOC_INGEST_PORT={_ingest_port!r} is not a port (1-65535). "
            f"Set IPS_SIEM_EMIT=0 to run without the SIEM."
        )

# Load signature-based detection rules from JSON file
# Not 443, 636 or 8443: what is on the wire there is encrypted (ips_json.py).
def load_rules(rules_file=None):
    """Load detection rules from a JSON file.

    Args:
        rules_file: Optional path to the rules file. Defaults to rules.json
            next to this module. Accepting a path keeps the loader testable.

    Returns:
        list: List of rule dictionaries with 'name', 'pattern', and 'ports' keys
    """
    if rules_file is None:
        rules_file = os.path.join(os.path.dirname(__file__), "rules.json")
    try:
        with open(rules_file, 'r') as f:
            rules = json.load(f)
    except FileNotFoundError as e:
        raise RuntimeError(
            f"IPS refusing to start: rules file not found at {rules_file}"
        ) from e
    except json.JSONDecodeError as e:
        raise RuntimeError(
            f"IPS refusing to start: invalid JSON in {rules_file}: {e}"
        ) from e

    if not rules:
        raise RuntimeError(
            f"IPS refusing to start: {rules_file} contains no signatures"
        )

    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            raise RuntimeError(f"IPS refusing to start: rule #{idx} is not an object")
        missing = {"name", "pattern", "ports"} - rule.keys()
        if missing:
            raise RuntimeError(
                f"IPS refusing to start: rule #{idx} missing keys {sorted(missing)}"
            )
        if not rule["pattern"]:
            raise RuntimeError(
                f"IPS refusing to start: rule '{rule['name']}' has an empty pattern"
            )
        if not isinstance(rule["ports"], list) or not rule["ports"]:
            raise RuntimeError(
                f"IPS refusing to start: rule '{rule['name']}' has no ports"
            )
        # Absent means block, as it did before the field existed. Anything
        # else unknown used to mean alert, so `"Block"` quietly never blocked.
        action = rule.get("action")
        if action is not None and action not in _MODE_CHOICES:
            raise RuntimeError(
                f"IPS refusing to start: rule '{rule['name']}' has action "
                f"{json.dumps(action)}, which is not block or alert"
            )
    return rules

def parse_extra_ports(spec):
    """Parse IPS_EXTRA_PORTS into [(port, behaves_like_port), ...].

    Accepts `3000` or `3000:80`, comma-separated. A bare port means `:80`,
    because HTTP on a non-standard port is overwhelmingly the case this
    exists for.

    Why an alias and not just a port list: widening the capture filter on its
    own achieves nothing. `find_matches()` gates every rule on
    `dst_port in rule["ports"]`, so packets arriving on an unknown port are
    captured and then rejected by all 95 signatures -- more work, same zero
    detections, and a filter that *looks* like it did something. The alias
    says which existing port's signatures should also apply.
    """
    pairs = []
    for entry in (spec or "").split(","):
        entry = entry.strip()
        if not entry:
            continue
        port_text, _, like_text = entry.partition(":")
        like_text = like_text or "80"
        try:
            port, like = int(port_text), int(like_text)
        except ValueError:
            raise RuntimeError(
                f"IPS refusing to start: IPS_EXTRA_PORTS entry {entry!r} is not "
                f"a port or port:port pair (e.g. '3000' or '3000:80')"
            ) from None
        for value in (port, like):
            if not 1 <= value <= 65535:
                raise RuntimeError(
                    f"IPS refusing to start: port {value} in IPS_EXTRA_PORTS "
                    f"entry {entry!r} is outside 1-65535"
                )
        pairs.append((port, like))
    return pairs


def apply_extra_ports(rules, pairs):
    """Extend `rules` in place so aliased ports inherit their model's rules.

    Returns the ports actually added, for the startup banner. Raises when an
    alias target matches no rule: silently adding a port that no signature
    covers would reintroduce exactly the bug this works around, and the
    operator would see capture happening and detections never firing.
    """
    added = []
    for port, like in pairs:
        matched = [rule for rule in rules if like in rule["ports"]]
        if not matched:
            covered = sorted({p for rule in rules for p in rule["ports"]})
            raise RuntimeError(
                f"IPS refusing to start: IPS_EXTRA_PORTS maps {port} to {like}, "
                f"but no signature covers port {like}.\n"
                f"Nothing would ever match on {port}.\n"
                f"Ports with signatures: {', '.join(str(p) for p in covered)}"
            )
        for rule in matched:
            if port not in rule["ports"]:
                rule["ports"].append(port)
        added.append((port, like, len(matched)))
    return added


RULES = load_rules()

# Non-standard ports the lab targets listen on. Juice Shop is HTTP on 3000
# and DVWA on 8080; neither is in any signature, so without this the IPS
# captures nothing from either and reports a clean run.
#   IPS_EXTRA_PORTS=3000          treat 3000 as HTTP
#   IPS_EXTRA_PORTS=3000,8080     both
#   IPS_EXTRA_PORTS=5433:5432     a Postgres on a non-default port
EXTRA_PORTS = apply_extra_ports(RULES, parse_extra_ports(os.environ.get("IPS_EXTRA_PORTS")))

# Union of every port referenced by a signature, aliases included. Capturing
# only this set with a BPF filter keeps irrelevant traffic out of the Python
# inspection path. Computed after the aliases are applied so the capture
# filter and the matcher cannot disagree about which ports are live.
MONITORED_PORTS = sorted({port for rule in RULES for port in rule["ports"]})


def build_bpf_filter(ports=MONITORED_PORTS):
    """Return a libpcap filter expression limiting capture to monitored ports.

    `dst port`, not `port`. With `port 80` the capture also took this host's
    own replies (source port 80) and its outbound requests to remote web
    servers, and a signature hit in either was attributed to this host's own
    address. Only inbound requests carry an attacker's source.
    """
    if not ports:
        return ""
    port_expr = " or ".join(f"dst port {p}" for p in ports)
    return f"(tcp or udp) and ({port_expr})"


BPF_FILTER = build_bpf_filter()