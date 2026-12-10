import os
import queue
import subprocess
import threading
import time
from datetime import datetime
from Configurations.config import LOG_FILE, BLOCKED_IPS

_IS_WINDOWS = os.name == "nt"


def _rule_name(ip_address):
    """Firewall rule name used for the Windows netsh backend."""
    return f"IPS Block {ip_address}"


_block_queue: "queue.Queue[tuple[str, str | None, int | None, float | None]]" = queue.Queue()
_blocker_thread: threading.Thread | None = None
_blocker_lock = threading.Lock()
_log_lock = threading.Lock()
_blocked_lock = threading.Lock()


def _is_blocked(ip_address):
    with _blocked_lock:
        return ip_address in BLOCKED_IPS


def _mark_blocked(ip_address):
    with _blocked_lock:
        BLOCKED_IPS.add(ip_address)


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
        print(log_entry)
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
        ip_address, attack_type, port, response_time = item
        try:
            _execute_block(ip_address, attack_type, port, response_time)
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
    if _IS_WINDOWS:
        cmd = ["netsh", "advfirewall", "firewall", "show", "rule", f"name={_rule_name(ip_address)}"]
    else:
        cmd = ["iptables", "-C", "INPUT", "-s", ip_address, "-j", "DROP",
               "-m", "comment", "--comment", RULE_COMMENT]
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

def _block_command(ip_address):
    """Return the platform command that installs a block rule for ip_address."""
    if _IS_WINDOWS:
        return [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={_rule_name(ip_address)}", "dir=in", "action=block",
            f"remoteip={ip_address}",
        ]
    return ["iptables", "-A", "INPUT", "-s", ip_address, "-j", "DROP",
            "-m", "comment", "--comment", RULE_COMMENT]


def _execute_block(ip_address, attack_type, port, response_time):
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


def block_ip(ip_address, attack_type=None, port=None, response_time=None):
    """Enqueue a block request; the blocker thread invokes the firewall.

    Args:
        ip_address (str): IP address to block
        attack_type (str): Type of attack detected
        port (int): Destination port of the attack
        response_time (float): Time from detection to block execution
    """
    if _is_blocked(ip_address):
        return
    _ensure_blocker_started()
    _block_queue.put((ip_address, attack_type, port, response_time))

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
    # The same spec as the install, comment included: `-D` matches on the
    # full rule, so a removal that omits any part of it silently fails.
    return ["iptables", "-D", "INPUT", "-s", ip_address, "-j", "DROP",
            "-m", "comment", "--comment", RULE_COMMENT]


def _list_command():
    if _IS_WINDOWS:
        return ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"]
    return ["iptables", "-S", "INPUT"]


def parse_blocked(output):
    """Source addresses this IPS has blocked, read back from the firewall.

    Parsed from the firewall's own output rather than from in-process state,
    because the rules outlive the process that added them -- which is the
    whole reason this is needed.
    """
    found = []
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
    """Addresses currently blocked by rules this IPS installed."""
    try:
        result = runner(_list_command())
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"could not read firewall rules: {exc}") from exc
    if result.returncode != 0:
        raise RuntimeError(
            f"could not read firewall rules (exit {result.returncode}): "
            f"{(result.stderr or result.stdout or '').strip()}"
        )
    return parse_blocked(result.stdout or "")


def unblock_ip(ip_address, runner=_default_runner):
    """Remove the block on one address. Returns True when a rule went away.

    Idempotent: removing a rule that is not there is success, not an error.
    Anyone cleaning up after a live run should not have to care which
    addresses are still blocked.
    """
    try:
        result = runner(_unblock_command(ip_address))
    except (OSError, subprocess.SubprocessError) as exc:
        raise RuntimeError(f"could not remove the rule: {exc}") from exc

    if result.returncode == 0:
        # Cleared only now. It used to be discarded before the return code
        # was checked, so a failed removal cleared the in-process record
        # while the firewall rule stood -- the IPS then believed the address
        # was unblocked and would not re-block it.
        with _blocked_lock:
            BLOCKED_IPS.discard(ip_address)
        log_event(f"Unblocked {ip_address}", event_type="INFO",
                  src_ip=ip_address)
        return True

    text = ((result.stderr or "") + (result.stdout or "")).lower()
    if "no rules match" in text or "does a matching rule exist" in text:
        with _blocked_lock:
            BLOCKED_IPS.discard(ip_address)
        return False
    raise RuntimeError(
        f"failed to remove the rule for {ip_address} "
        f"(exit {result.returncode}): "
        f"{((result.stderr or result.stdout) or '').strip()}"
    )
