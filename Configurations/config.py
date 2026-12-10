
import json
import os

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

    if os.name != "nt":
        return "lo"

    try:
        from scapy.arch.windows import get_windows_if_list
    except Exception:
        # scapy absent or unimportable: hand back the conventional Npcap
        # loopback name and let the sniffer report the real error.
        return "Npcap Loopback Adapter"

    try:
        interfaces = get_windows_if_list()
    except Exception:
        return "Npcap Loopback Adapter"

    names = [i.get("name", "") for i in interfaces]
    for wanted in ("Npcap Loopback Adapter", "Adapter for loopback traffic capture"):
        if wanted in names:
            return wanted
    for name in names:
        if "loopback" in name.lower():
            return name
    # No loopback adapter installed. Npcap offers it as an install-time
    # option, so its absence is normal; fall back to the first interface
    # that has an address and say so at startup.
    for interface in interfaces:
        if interface.get("ips") and interface.get("name"):
            return interface["name"]
    return names[0] if names else "Npcap Loopback Adapter"


INTERFACE = _default_interface()


def available_interfaces():
    """Interface names on this machine, for error messages."""
    try:
        if os.name == "nt":
            from scapy.arch.windows import get_windows_if_list
            return [i.get("name", "") for i in get_windows_if_list() if i.get("name")]
        from scapy.arch import get_if_list
        return list(get_if_list())
    except Exception:
        return []


def is_loopback_interface(name):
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
MODE = os.environ.get("IPS_MODE", "block").strip().lower()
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

ALLOWED_IPS = _NEVER_BLOCK | {
    entry.strip()
    for entry in os.environ.get("IPS_ALLOWED_IPS", "").split(",")
    if entry.strip()
}

# Packet-inspection worker pool and bounded hand-off queue.
NUM_WORKERS = int(os.environ.get("IPS_NUM_WORKERS", "2"))
QUEUE_MAXSIZE = int(os.environ.get("IPS_QUEUE_MAXSIZE", "10000"))

# Performance configuration for packet inspection pipeline
PACKET_PROCESSING_CONFIG = {
    "store_packets": False,  # Optimize memory by not storing packets
    "timeout": 0,            # Continuous monitoring
}

# Load signature-based detection rules from JSON file
# Rules cover 7+ critical ports: HTTP (80), HTTPS (443), FTP (21), SSH (22), SMTP (25), MySQL (3306), PostgreSQL (5432)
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
    return rules

RULES = load_rules()

# Union of every port referenced by a signature. Capturing only this set with a
# BPF filter keeps irrelevant traffic out of the Python inspection path.
MONITORED_PORTS = sorted({port for rule in RULES for port in rule["ports"]})


def build_bpf_filter(ports=MONITORED_PORTS):
    """Return a libpcap filter expression limiting capture to monitored ports."""
    if not ports:
        return ""
    port_expr = " or ".join(f"port {p}" for p in ports)
    return f"(tcp or udp) and ({port_expr})"


BPF_FILTER = build_bpf_filter()