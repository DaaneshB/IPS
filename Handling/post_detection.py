import os
import queue
import subprocess
import threading
import time
from datetime import datetime
import Configurations.config as _config
from Configurations.config import LOG_FILE, BLOCKED_IPS

_IS_WINDOWS = os.name == "nt"


def _rule_name(ip_address):
    """Firewall rule name used for the Windows netsh backend."""
    return f"IPS Block {ip_address}"


#: Bounded. A spray of spoofed sources that fail confirmation used to grow
#: this without limit, each item a conntrack subprocess run in series, with
#: real blocks waiting behind them. Overflow is dropped and counted.
_BLOCK_QUEUE_MAX = 1024
_block_queue: "queue.Queue[tuple]" = queue.Queue(maxsize=_BLOCK_QUEUE_MAX)
_block_queue_dropped = 0

#: Sources that just failed conntrack confirmation, and when that expires.
#: Without it every 5 matching spoofed packets queue another conntrack run.
_UNCONFIRMED_TTL_SECONDS = 30.0
_unconfirmed_until: dict[str, float] = {}
_blocker_thread: threading.Thread | None = None
_blocker_lock = threading.Lock()
_log_lock = threading.Lock()
_blocked_lock = threading.Lock()


#: ipset backend: when each in-process "already blocked" entry expires. The
#: set entry times out in the kernel, and without this the IPS would go on
#: believing the address was blocked and never block it again.
_blocked_until: dict[str, float] = {}


def _uses_ipset():
    return not _IS_WINDOWS and _config.FIREWALL_BACKEND == "ipset"


def _is_blocked(ip_address):
    with _blocked_lock:
        if ip_address not in BLOCKED_IPS:
            return False
        until = _blocked_until.get(ip_address)
        if until is not None and until <= time.monotonic():
            BLOCKED_IPS.discard(ip_address)
            _blocked_until.pop(ip_address, None)
            return False
        return True


def _mark_blocked(ip_address):
    with _blocked_lock:
        BLOCKED_IPS.add(ip_address)
        if _uses_ipset():
            _blocked_until[ip_address] = (
                time.monotonic() + _config.BLOCK_TIMEOUT_SECONDS)


def log_event(message, event_type="INFO", src_ip=None, attack_type=None, port=None, response_time=None):
    """Logs alert to file with comprehensive forensic data.

    Args:
        message (str): Primary log message
        event_type (str): Type of event (INFO, ALERT, BLOCK)
        src_ip (str): Source IP address of the threat
        attack_type (str): Type of attack detected
        port (int): Destination port of the attack
        response_time (float): Time from detection to block in seconds
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]

    log_entry = f"[{timestamp}] [{event_type}] {message}"
    if src_ip:
        log_entry += f" | SRC_IP: {src_ip}"
    if attack_type:
        log_entry += f" | ATTACK: {attack_type}"
    if port:
        log_entry += f" | PORT: {port}"
    if response_time is not None:
        log_entry += f" | RESPONSE_TIME: {response_time*1000:.2f}ms"

    with _log_lock:
        try:
            print(log_entry)
        except (OSError, ValueError):
            # A closed or broken stdout (detached console, closed pipe under
            # a service manager). This used to raise out of the worker's own
            # error handler and kill the inspection thread with it.
            pass
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as log_file:
                log_file.write(log_entry + "\n")
        except OSError as e:
            # Never let a logging failure (disk full, permissions) take down a
            # packet/blocker worker; the console line above still went out.
            print(f"[{timestamp}] [ERROR] Failed to write log file: {e}")


def _blocker_worker():
    """Single dedicated thread that runs firewall subprocess calls.

    Packet workers enqueue block requests and return immediately, so a slow
    iptables/netsh invocation cannot stall packet inspection.
    """
    while True:
        item = _block_queue.get()
        if item is None:
            _block_queue.task_done()
            break
        ip_address, attack_type, port, response_time, src_port = item
        try:
            _execute_block(ip_address, attack_type, port, response_time,
                           src_port=src_port)
        except Exception as e:
            log_event(f"Blocker thread error for {ip_address}: {e}", event_type="ERROR", src_ip=ip_address)
        finally:
            _block_queue.task_done()


def _ensure_blocker_started():
    global _blocker_thread
    with _blocker_lock:
        if _blocker_thread is None or not _blocker_thread.is_alive():
            _blocker_thread = threading.Thread(target=_blocker_worker, name="ips-blocker", daemon=True)
            _blocker_thread.start()


def _firewall_rule_exists(ip_address):
    """Return True if a block rule for ip_address is already installed.

    Prevents duplicate firewall rules accumulating across process restarts,
    which would otherwise leak rules indefinitely. Dispatches to netsh on
    Windows and iptables elsewhere.
    """
    cmd = _check_command(ip_address)
    try:
        result = subprocess.run(cmd, capture_output=True, timeout=5)
        return result.returncode == 0
    except Exception:
        return False


#: Stamped on every rule this IPS installs, so its own rules can be told
#: apart from the operator's.
#:
#: Without it the POSIX parser keyed on "any line containing -s and DROP",
#: which matches any administrator's DROP rule. On a realistic `iptables -S
#: INPUT`, `list_blocked()` reported three addresses -- 10.0.0.0/8,
#: 192.168.1.50 and 198.51.100.4 -- of which exactly one was the IPS's, and
#: `unblock.py --all` would then have deleted the operator's rule for
#: 192.168.1.50. The Windows branch was already scoped by the rule name; the
#: POSIX branch had no equivalent.
#:
#: The test fixture hid it: it only ever contained rules the IPS itself would
#: have added, so an over-broad match was unobservable.
RULE_COMMENT = "IPS Block"

#: ipset set names, one per address family (a set holds one family).
IPSET_V4 = "ips-block"
IPSET_V6 = "ips-block6"


def _is_v6(ip_address):
    return ":" in ip_address


def _iptables(ip_address):
    """iptables for IPv4, ip6tables for IPv6. IPv6 used to be inspected and
    never blocked, because only the IPv4 tool was ever invoked."""
    return "ip6tables" if _is_v6(ip_address) else "iptables"


def _set_name(ip_address):
    return IPSET_V6 if _is_v6(ip_address) else IPSET_V4


def _rule_spec(ip_address):
    """The iptables rule spec, shared by -I, -C and -D so they cannot drift."""
    return ["INPUT", "-s", ip_address, "-j", "DROP",
            "-m", "comment", "--comment", RULE_COMMENT]


def _block_command(ip_address):
    """Return the platform command that installs a block rule for ip_address."""
    if _IS_WINDOWS:
        # netsh takes IPv4 and IPv6 alike in remoteip.
        return [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={_rule_name(ip_address)}", "dir=in", "action=block",
            f"remoteip={ip_address}",
        ]
    if _uses_ipset():
        return ["ipset", "add", _set_name(ip_address), ip_address, "-exist"]
    spec = _rule_spec(ip_address)
    return [_iptables(ip_address), "-I", spec[0], "1"] + spec[1:]


def _check_command(ip_address):
    if _IS_WINDOWS:
        return ["netsh", "advfirewall", "firewall", "show", "rule",
                f"name={_rule_name(ip_address)}"]
    if _uses_ipset():
        return ["ipset", "test", _set_name(ip_address), ip_address]
    return [_iptables(ip_address), "-C"] + _rule_spec(ip_address)


# ---------------------------------------------------------------------------
# ipset backend setup
# ---------------------------------------------------------------------------

_ipset_ready: set[str] = set()


def _ensure_ipset(ip_address, runner=None):
    """Create the set and its single DROP rule once per address family.

    Idempotent across restarts: `create -exist` leaves an existing set alone
    and the rule is only inserted when `-C` says it is missing.
    """
    run = runner or (lambda cmd: subprocess.run(cmd, capture_output=True, timeout=5))
    name = _set_name(ip_address)
    if name in _ipset_ready:
        return True
    family = "inet6" if _is_v6(ip_address) else "inet"
    create = run(["ipset", "create", name, "hash:ip", "family", family,
                  "timeout", str(_config.BLOCK_TIMEOUT_SECONDS),
                  "maxelem", str(_config.BLOCK_MAX), "-exist"])
    if create.returncode != 0:
        return False
    rule = ["INPUT", "-m", "set", "--match-set", name, "src", "-j", "DROP",
            "-m", "comment", "--comment", RULE_COMMENT]
    tool = _iptables(ip_address)
    if run([tool, "-C"] + rule).returncode != 0:
        if run([tool, "-I", "INPUT", "1"] + rule[1:]).returncode != 0:
            return False
    _ipset_ready.add(name)
    return True


# ---------------------------------------------------------------------------
# conntrack confirmation
# ---------------------------------------------------------------------------

#: conntrack TCP states that do not prove a completed handshake. CLOSE is one
#: of them, ASSURED or not: a forger who sends a SYN and then bare ACKs with
#: guessed numbers gets the entry to ESTABLISHED and ASSURED, because
#: conntrack accepts a wide window of them; the host knows better and answers
#: with a RST, which makes it CLOSE.
_PRE_HANDSHAKE = {"NONE", "SYN_SENT", "SYN_SENT2", "SYN_RECV", "CLOSE"}
_conntrack_warned = False


def conntrack_command(ip_address, src_port=None, dst_port=None):
    """`conntrack -L` for the flow that carried the detection.

    The query used to be `-s <ip>` alone, so *any* flow from that address
    counted as proof. The operator's own address always has one (an admin
    SSH session, the SIEM's scheduled pull), so an off-path attacker could
    spoof a few ACK segments "from" it carrying a signature, pass both checks,
    and have the IPS firewall the operator off the box. Naming the ports
    makes the proof about the flow that matched, which a spoofer cannot have
    completed.
    """
    cmd = ["conntrack", "-L", "-p", "tcp", "-s", ip_address]
    if _is_v6(ip_address):
        cmd[2:2] = ["-f", "ipv6"]
    if src_port is not None:
        cmd += ["--sport", str(int(src_port))]
    if dst_port is not None:
        cmd += ["--dport", str(int(dst_port))]
    return cmd


def handshake_in(output):
    """Whether `conntrack -L` output holds a TCP flow past the handshake.

    Any later state counts, TIME_WAIT included (a short HTTP
    request is often over by the time the blocker looks), but only with
    [ASSURED]. With the default nf_conntrack_tcp_loose=1 a lone mid-stream
    ACK is picked up as ESTABLISHED, so the state on its own is not proof;
    the kernel sets ASSURED only after a valid answer in the reply direction,
    and its RST to a forged ACK is not one.
    """
    for line in output.splitlines():
        parts = line.split()
        # "tcp      6 431999 ESTABLISHED src=... dst=... ... [ASSURED]"
        if (len(parts) > 3 and parts[0] == "tcp" and parts[3].isupper()
                and parts[3] not in _PRE_HANDSHAKE and "[ASSURED]" in parts):
            return True
    return False


def _handshake_completed(ip_address, runner=None, src_port=None, dst_port=None):
    """True if conntrack holds the TCP flow past the handshake, False if it
    holds none, None if conntrack could not be asked."""
    run = runner or (lambda cmd: subprocess.run(cmd, capture_output=True,
                                                text=True, timeout=5))
    try:
        result = run(conntrack_command(ip_address, src_port, dst_port))
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    raw = getattr(result, "stdout", "") or ""
    output = raw if isinstance(raw, str) else raw.decode("utf-8", "replace")
    return handshake_in(output)


def _recently_unconfirmed(ip_address):
    with _blocked_lock:
        until = _unconfirmed_until.get(ip_address)
        if until is None:
            return False
        if until <= time.monotonic():
            _unconfirmed_until.pop(ip_address, None)
            return False
        return True


def _confirm_source(ip_address, src_port=None, dst_port=None):
    """Whether a Linux block may go ahead, per IPS_CONNTRACK_CHECK."""
    global _conntrack_warned
    mode = _config.CONNTRACK_CHECK
    if _IS_WINDOWS or mode == "off":
        return True
    verdict = _handshake_completed(ip_address, src_port=src_port,
                                   dst_port=dst_port)
    if verdict is True:
        return True
    if verdict is False:
        with _blocked_lock:
            if len(_unconfirmed_until) > 4096:
                _unconfirmed_until.clear()
            _unconfirmed_until[ip_address] = (
                time.monotonic() + _UNCONFIRMED_TTL_SECONDS)
        log_event(
            f"Not blocking {ip_address}: conntrack has no completed TCP "
            f"connection for the matching flow (possible spoofed source)",
            event_type="INFO", src_ip=ip_address)
        return False
    if mode == "on":
        log_event(
            f"Not blocking {ip_address}: IPS_CONNTRACK_CHECK=on and conntrack "
            f"could not be queried (install the conntrack package, run as root)",
            event_type="ERROR", src_ip=ip_address)
        return False
    if not _conntrack_warned:
        _conntrack_warned = True
        log_event(
            "conntrack unavailable; blocking on the packet-level ACK check "
            "alone. Install the conntrack package to confirm sources.",
            event_type="WARNING")
    return True


def _execute_block(ip_address, attack_type, port, response_time, src_port=None):
    if _config.is_allowed(ip_address):
        # Checked again here, at the last moment, so no caller can reach the
        # firewall with an allowlisted address.
        return
    if not _confirm_source(ip_address, src_port=src_port, dst_port=port):
        return
    if _uses_ipset() and not _ensure_ipset(ip_address):
        log_event(f"Failed to set up ipset {_set_name(ip_address)}; cannot block {ip_address}",
                  event_type="ERROR", src_ip=ip_address)
        return
    if _firewall_rule_exists(ip_address):
        _mark_blocked(ip_address)
        log_event(
            f"IP {ip_address} already blocked at firewall; skipping duplicate rule",
            event_type="INFO",
            src_ip=ip_address,
        )
        return

    block_start = time.time()
    try:
        result = subprocess.run(
            _block_command(ip_address),
            capture_output=True,
            timeout=5,
        )
        block_duration = time.time() - block_start

        if result.returncode == 0:
            total_response = (
                response_time + block_duration if response_time is not None else block_duration
            )
            log_event(
                f"Blocked IP: {ip_address}",
                event_type="BLOCK",
                src_ip=ip_address,
                attack_type=attack_type,
                port=port,
                response_time=total_response,
            )
            _mark_blocked(ip_address)
        else:
            log_event(
                f"Failed to block IP: {ip_address}",
                event_type="ERROR",
                src_ip=ip_address,
            )
    except subprocess.TimeoutExpired:
        log_event(f"Timeout blocking IP {ip_address}", event_type="ERROR", src_ip=ip_address)
    except Exception as e:
        log_event(f"Error blocking IP {ip_address}: {str(e)}", event_type="ERROR", src_ip=ip_address)


def block_ip(ip_address, attack_type=None, port=None, response_time=None,
             src_port=None):
    """Enqueue a block request; the blocker thread invokes the firewall.

    Args:
        ip_address (str): IP address to block
        attack_type (str): Type of attack detected
        port (int): Destination port of the attack
        response_time (float): Time from detection to block execution
        src_port (int): Source port of the matching packet; with `port` it
            names the exact flow conntrack must confirm
    """
    global _block_queue_dropped
    if _is_blocked(ip_address) or _recently_unconfirmed(ip_address):
        return
    _ensure_blocker_started()
    try:
        _block_queue.put_nowait(
            (ip_address, attack_type, port, response_time, src_port))
    except queue.Full:
        _block_queue_dropped += 1
        if _block_queue_dropped == 1 or _block_queue_dropped % 1000 == 0:
            log_event(
                f"Block queue full; dropped {_block_queue_dropped} block "
                f"request(s) so far", event_type="WARNING", src_ip=ip_address)

# ---------------------------------------------------------------------------
# Undoing a block
# ---------------------------------------------------------------------------
#
# This did not exist. Blocks were installed and never removed, and on Windows
# a `netsh advfirewall` rule survives a reboot -- so a single false positive
# on a live capture left a permanent inbound-block rule with no tooling to
# find it, let alone remove it. An IPS that can only ever add rules is not
# finished.
#
# `runner` is injectable so the command construction and parsing are testable
# without touching a real firewall, which is the only way this gets covered on
# a machine where the tests are not run as root.


def _default_runner(cmd, timeout=10):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def _unblock_command(ip_address):
    """The command that removes the rule `_block_command` installs."""
    if _IS_WINDOWS:
        return ["netsh", "advfirewall", "firewall", "delete", "rule",
                f"name={_rule_name(ip_address)}"]
    if _uses_ipset():
        return ["ipset", "del", _set_name(ip_address), ip_address]
    # The same spec as the install, comment included: `-D` matches on the
    # full rule, so a removal that omits any part of it silently fails.
    return [_iptables(ip_address), "-D"] + _rule_spec(ip_address)


def _host(address):
    """`198.51.100.4/32`, as iptables prints it, without the full-length prefix."""
    for suffix in ("/32", "/128"):
        if address.endswith(suffix) and _is_v6(address) == (suffix == "/128"):
            return address[:-len(suffix)]
    return address


def _unblock_commands(ip_address):
    """The removal for every backend, the configured one first.

    A block outlives the setting that made it. When the default moved from
    iptables to ipset, undoing an older block looked only in the set and left
    the iptables rule in place.
    """
    if _IS_WINDOWS:
        return [_unblock_command(ip_address)]
    from_table = [_iptables(ip_address), "-D"] + _rule_spec(ip_address)
    host = _host(ip_address)
    if "/" in host:
        # A network. The sets hold single addresses only, and `ipset del`
        # with a prefix removes every member inside it.
        return [from_table]
    from_set = ["ipset", "del", _set_name(host), host]
    return [from_set, from_table] if _uses_ipset() else [from_table, from_set]


def _list_commands():
    """Every listing to read, as (command, required). Both backends, for the
    reason in `_unblock_commands`. The IPv6 ones may legitimately be absent."""
    if _IS_WINDOWS:
        return [(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"], True)]
    return [(["ipset", "list", IPSET_V4], True), (["ipset", "list", IPSET_V6], False),
            (["iptables", "-S", "INPUT"], True), (["ip6tables", "-S", "INPUT"], False)]


def _means_absent(text):
    """Text in a failed command that means "there was nothing there"."""
    text = text.lower()
    return ("no rules match" in text or "does a matching rule exist" in text
            or "it's not added" in text or "does not exist" in text)


def parse_blocked(output):
    """Source addresses this IPS has blocked, read back from the firewall.

    Parsed from the firewall's own output rather than from in-process state,
    because the rules outlive the process that added them -- which is the
    whole reason this is needed.
    """
    found = []
    if "Members:" in output:
        # `ipset list`: one member per line after the header, optionally
        # followed by "timeout N".
        members = output.split("Members:", 1)[1]
        for line in members.splitlines():
            parts = line.split()
            if parts and parts[0] not in found:
                found.append(parts[0])
        return found
    if _IS_WINDOWS:
        for line in output.splitlines():
            # "Rule Name:   IPS Block 198.51.100.4"
            marker = "IPS Block "
            if marker in line:
                candidate = line.split(marker, 1)[1].strip()
                if candidate and candidate not in found:
                    found.append(candidate)
    else:
        for line in output.splitlines():
            parts = line.split()
            # The comment is required, not optional. It is what distinguishes
            # this IPS's rules from the operator's, and without it `--all`
            # deletes rules it never created.
            if RULE_COMMENT not in line:
                continue
            if "-s" not in parts or "DROP" not in parts:
                continue
            address = parts[parts.index("-s") + 1]
            # The prefix is preserved. Stripping "/8" produced a /32 address
            # whose `-D` could never match the /8 rule it came from, so the
            # removal reported success having done nothing.
            if address not in found:
                found.append(address)
    return found


def list_blocked(runner=_default_runner):
    """Addresses currently blocked by rules this IPS installed.

    A set that was never created is empty, and a tool that is not installed
    cannot be holding a block. Anything else that stops a required listing is
    an error, and so is finding no firewall tool at all.
    """
    found = []
    missing = None
    looked = False
    for command, required in _list_commands():
        try:
            result = runner(command)
        except FileNotFoundError as exc:
            missing = exc
            continue
        except (OSError, subprocess.SubprocessError) as exc:
            if required:
                raise RuntimeError(f"could not read firewall rules: {exc}") from exc
            continue
        text = (result.stderr or result.stdout or "").strip()
        if result.returncode != 0:
            if required and not _means_absent(text):
                raise RuntimeError(
                    f"could not read firewall rules (exit {result.returncode}): "
                    f"{text}"
                )
            looked = looked or required
            continue  # no ip6tables, or the set was never created
        looked = True
        for address in parse_blocked(result.stdout or ""):
            if _host(address) not in map(_host, found):
                found.append(address)
    if not looked:
        raise RuntimeError(f"could not read firewall rules: {missing}")
    return found


def unblock_ip(ip_address, runner=_default_runner):
    """Remove the block on one address, from whichever backend holds it.
    Returns True when a rule went away.

    Idempotent: removing a rule that is not there is success, not an error.
    Anyone cleaning up after a live run should not have to care which
    addresses are still blocked.
    """
    removed = False
    missing = None
    looked = False
    for command in _unblock_commands(ip_address):
        try:
            result = runner(command)
        except FileNotFoundError as exc:
            missing = exc  # not installed, so it holds no block
            continue
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"could not remove the rule: {exc}") from exc
        looked = True
        if result.returncode == 0:
            removed = True
        elif not _means_absent((result.stderr or "") + (result.stdout or "")):
            raise RuntimeError(
                f"failed to remove the rule for {ip_address} "
                f"(exit {result.returncode}): "
                f"{((result.stderr or result.stdout) or '').strip()}"
            )
    if not looked:
        raise RuntimeError(f"could not remove the rule: {missing}")

    if removed:
        # Cleared only now. It used to be discarded before the return code
        # was checked, so a failed removal cleared the in-process record
        # while the firewall rule stood -- the IPS then believed the address
        # was unblocked and would not re-block it.
        with _blocked_lock:
            BLOCKED_IPS.discard(ip_address)
        log_event(f"Unblocked {ip_address}", event_type="INFO",
                  src_ip=ip_address)
        return True

    with _blocked_lock:
        BLOCKED_IPS.discard(ip_address)
    return False
