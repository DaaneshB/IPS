"""ipsd against a real kernel: capture, detect, confirm with conntrack,
block, list, unblock -- inside a throwaway network namespace.

Runs only where that is possible: Linux, root (or CAP_NET_ADMIN +
CAP_SYS_ADMIN), `unshare`, `iptables`, `ipset`, `conntrack`, and an ipsd
built with `--features live`. Everywhere else it skips -- including every
developer laptop, where it must never touch the host firewall. The
namespace is the safety: the rules it installs vanish with it.

Addresses are RFC 5737 (192.0.2.0/24, 2001:db8::/32 for IPv6) on the
namespace's own loopback.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

import pytest

from tools.ips_eval import find_ipsd

IPS_ROOT = Path(__file__).resolve().parents[1]
RULES = IPS_ROOT / "Configurations" / "rules.json"
IPSD = find_ipsd()


def _live_build() -> bool:
    if IPSD is None:
        return False
    out = subprocess.run([str(IPSD), "--version"], capture_output=True, text=True)
    return "live capture" in out.stdout


def _can_unshare() -> bool:
    if not sys.platform.startswith("linux") or os.geteuid() != 0:
        return False
    if not all(shutil.which(t) for t in ("unshare", "ip", "iptables", "ipset", "conntrack")):
        return False
    return subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0


def _has_ipv6() -> bool:
    import socket
    try:
        socket.socket(socket.AF_INET6).close()
        return True
    except OSError:
        return False


if os.environ.get("IPSD_TEST_AS_ROOT"):  # CI: all of this skipping is a failure
    assert _can_unshare() and _live_build() and "IPSD_FAULT_BIN" in os.environ

pytestmark = pytest.mark.skipif(
    not (_can_unshare() and _live_build()),
    reason="needs Linux root with unshare/iptables/ipset/conntrack and ipsd built --features live",
)

CLIENT = textwrap.dedent('''
    import socket, sys
    fam, src, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    n = int(sys.argv[4])
    af = socket.AF_INET6 if fam == "6" else socket.AF_INET
    out = []
    for _ in range(n):
        s = socket.socket(af); s.settimeout(1.5); s.bind((src, 0))
        try:
            s.connect((dst, 8080))
            s.sendall(b"GET /?q=1 union select 1 HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n")
            s.recv(100); out.append("ok")
        except OSError as e:
            out.append(type(e).__name__)
        finally:
            s.close()
    print(" ".join(out))
''')

SERVER = textwrap.dedent('''
    import http.server, os, socket, sys

    class Server(http.server.ThreadingHTTPServer):
        address_family = socket.AF_INET6

        def server_bind(self):
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            super().server_bind()

    try:
        srv = Server(("::", 8080), http.server.BaseHTTPRequestHandler)
    except OSError:  # a kernel without IPv6
        srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8080), http.server.BaseHTTPRequestHandler)
    open(os.path.join(os.environ["OUT"], "server.ready"), "w").close()
    srv.serve_forever()
''')

SCRIPT = textwrap.dedent('''
    set -u
    ip link set lo up
    ip addr add 192.0.2.1/32 dev lo; ip addr add 192.0.2.9/32 dev lo
    ip -6 addr add 2001:db8::1/128 dev lo nodad; ip -6 addr add 2001:db8::9/128 dev lo nodad
    iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    ip6tables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null
    python3 "$OUT/server.py" >"$OUT/server.out" 2>&1 &
    for _ in $(seq 50); do [ -e "$OUT/server.ready" ] && break; sleep 0.1; done
    $RUNAS "$IPSD" run --rules "$RULES" --seconds 6 > "$OUT/run.out" 2>&1 &
    sleep 1.5
    echo "attack: $(python3 "$OUT/client.py" "$FAM" "$SRC" "$DST" 6)"
    sleep 1
    echo "after: $(python3 "$OUT/client.py" "$FAM" "$SRC" "$DST" 1)"
    echo "list: $("$IPSD" list | tail -n +2 | tr -d ' ' | tr '\\n' ' ')"
    # As an admin's shell runs it: without the service's IPS_FIREWALL.
    echo "listdefault: $(env -u IPS_FIREWALL "$IPSD" list | tail -n +2 | wc -l)"
    env -u IPS_FIREWALL "$IPSD" unblock --all >/dev/null
    echo "unblocked: $(python3 "$OUT/client.py" "$FAM" "$SRC" "$DST" 1)"
    wait %2; echo "exit: $?"
    kill %1
''')


def _run(tmp_path: Path, family: str, firewall: str, extra_env: dict | None = None) -> dict:
    (tmp_path / "client.py").write_text(CLIENT)
    (tmp_path / "server.py").write_text(SERVER)
    src, dst = ("2001:db8::9", "2001:db8::1") if family == "6" else ("192.0.2.9", "192.0.2.1")
    env = {
        "PATH": os.environ["PATH"], "IPSD": str(IPSD), "RULES": str(RULES), "OUT": str(tmp_path),
        "FAM": family, "SRC": src, "DST": dst, "RUNAS": "",
        "IPS_MODE": "block", "IPS_SIEM_EMIT": "0", "IPS_EXTRA_PORTS": "8080",
        "IPS_FIREWALL": firewall, "IPS_LOG_FILE": str(tmp_path / "ips.log"),
        **(extra_env or {}),
    }
    proc = subprocess.run(["unshare", "-n", "bash", "-c", SCRIPT], env=env, capture_output=True,
                          text=True, timeout=60)
    lines = dict(line.split(": ", 1) for line in proc.stdout.splitlines() if ": " in line)
    lines["log"] = (tmp_path / "ips.log").read_text() if (tmp_path / "ips.log").exists() else ""
    lines["run"] = (tmp_path / "run.out").read_text()
    return lines


@pytest.mark.parametrize("family,firewall", [("4", "iptables"), ("6", "iptables"), ("4", "ipset")])
def test_blocks_a_proven_attacker_then_unblocks(tmp_path, family, firewall):
    if family == "6" and not _has_ipv6():
        pytest.skip("this kernel has no IPv6")
    r = _run(tmp_path, family, firewall)
    assert r["attack"].split() == ["ok"] * 6, r
    assert "[BLOCK] Blocked IP:" in r["log"], r["log"]
    assert r["after"] == "TimeoutError", "the block did not take: " + r["run"]
    assert r["list"].strip(), "ipsd list showed nothing"
    assert r["listdefault"].strip() == "1", "list without IPS_FIREWALL missed the block"
    assert r["unblocked"] == "ok"
    assert r["exit"] == "0", r["run"]


@pytest.mark.parametrize("grant", ["ambient", "file"])
def test_blocks_as_an_unprivileged_user_with_capabilities(grant):
    """Not root: only CAP_NET_RAW (capture) and CAP_NET_ADMIN (iptables,
    ipset, conntrack). `ambient` is how deploy/ipsd.service grants them
    (AmbientCapabilities=); `file` is how the container image does
    (setcap on the binary), where ipsd must pass them on to the firewall
    tools itself (caps.rs)."""
    if not (shutil.which("setpriv") and shutil.which("setcap")):
        pytest.skip("setpriv/setcap not installed")
    # A directory the unprivileged user can reach (pytest's tmp_path sits
    # under a 0700 parent, and the checkout may be under /root).
    tmp_path = Path(tempfile.mkdtemp(prefix="ipsd-nobody-"))
    tmp_path.chmod(0o777)
    binary, rules = tmp_path / "ipsd", tmp_path / "rules.json"
    shutil.copy2(IPSD, binary)
    shutil.copy2(RULES, rules)
    binary.chmod(0o755)
    rules.chmod(0o644)
    runas = "setpriv --reuid=65534 --regid=65534 --clear-groups"
    if grant == "ambient":
        runas += " --inh-caps=+net_admin,+net_raw --ambient-caps=+net_admin,+net_raw"
    else:
        subprocess.run(["setcap", "cap_net_admin,cap_net_raw+eip", str(binary)], check=True)
    r = _run(tmp_path, "4", "iptables", {"IPSD": str(binary), "RULES": str(rules), "RUNAS": runas})
    try:
        assert "[BLOCK] Blocked IP:" in r["log"], r["run"] + r["log"]
        assert r["after"] == "TimeoutError"
        assert r["exit"] == "0", r["run"]
    finally:
        shutil.rmtree(tmp_path, ignore_errors=True)


def test_alert_mode_installs_nothing(tmp_path):
    r = _run(tmp_path, "4", "iptables", {"IPS_MODE": "alert"})
    assert r["log"].count("[ALERT]") >= 6
    assert "[BLOCK]" not in r["log"]
    assert r["after"] == "ok" and r["list"].strip() == ""


def test_no_conntrack_flow_no_block(tmp_path):
    """IPS_CONNTRACK_CHECK=on with conntrack unusable (not on PATH): refuse."""
    path = ":".join(p for p in os.environ["PATH"].split(":")
                    if not (Path(p) / "conntrack").exists())
    r = _run(tmp_path, "4", "iptables", {"IPS_CONNTRACK_CHECK": "on", "PATH": path})
    assert "[BLOCK]" not in r["log"]
    assert "IPS_CONNTRACK_CHECK=on and conntrack could not be queried" in r["log"]
    assert r["after"] == "ok"


FLOOD = textwrap.dedent('''
    set -u
    ip link set lo up; ip addr add 192.0.2.1/32 dev lo; ip addr add 192.0.2.9/32 dev lo
    "$IPSD" run --rules "$RULES" --seconds 4 > "$OUT/run.out" 2>&1 &
    sleep 1.5
    python3 -c "
    import socket
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('192.0.2.9', 0))
    for i in range(20000):
        s.sendto(b'GET /?q=1 union select %d HTTP/1.1' % i, ('192.0.2.1', 80))
    "
    wait %1; echo "exit: $?"
''')


def _summary(run: str) -> dict:
    """The shutdown summary's counters."""
    import re
    stats = json.loads(re.search(r"Statistics: (\{.*\})", run).group(1))["packets"]
    stats["unaccounted"] = int(run.split("Unaccounted For: ")[1].split()[0])
    return stats


def _flood(tmp_path: Path, script: str = FLOOD, ipsd: Path | None = None, **env) -> tuple:
    full = {"PATH": os.environ["PATH"], "IPSD": str(ipsd or IPSD), "RULES": str(RULES),
            "OUT": str(tmp_path), "IPS_MODE": "alert", "IPS_SIEM_EMIT": "0",
            "IPS_LOG_FILE": str(tmp_path / "ips.log"), **env}
    proc = subprocess.run(["unshare", "-n", "bash", "-c", script], env=full, capture_output=True,
                          text=True, timeout=60)
    return proc.stdout, (tmp_path / "run.out").read_text(), (tmp_path / "ips.log").read_text()


def _told(log: str) -> int:
    """Hits the ALERT lines speak for: one each, or the number they carry."""
    import re
    more = [int(n) for n in re.findall(r"\[ALERT\].*, (\d+) more since the last line", log)]
    return log.count("[ALERT]") - len(more) + sum(more)


def test_a_full_queue_drops_and_says_so(tmp_path):
    """The drop counter under load: one worker, a queue of 1, a UDP burst.
    UDP so nothing is blockable and nothing needs a listener."""
    out, run, log = _flood(tmp_path, IPS_NUM_WORKERS="1", IPS_QUEUE_MAXSIZE="1")
    assert "exit: 0" in out, run
    n = _summary(run)
    assert n["queue_dropped"] > 0, run
    assert "[WARNING] NOT INSPECTED: " in log
    assert n["unaccounted"] == 0 and n["queued"] == 0, n
    assert _told(log) == n["inspected"], "every inspected packet here is an attack"


@pytest.mark.parametrize("workers", ["1", "3"])
def test_a_flood_writes_a_handful_of_lines_that_add_up(tmp_path, workers):
    out, run, log = _flood(tmp_path, IPS_NUM_WORKERS=workers)
    assert "exit: 0" in out, run
    n = _summary(run)
    assert n["unaccounted"] == 0
    # Loopback shows a packet once here: 20,000 sent, all seen one way or another.
    assert n["captured"] + n["kernel_dropped"] >= 20_000, n
    assert log.count("[ALERT]") == 11, "ten, then one line for the rest"
    assert _told(log) == n["inspected"]


STATUS = textwrap.dedent('''
    set -u
    ip link set lo up
    "$IPSD" run --rules "$RULES" --seconds 3 > "$OUT/run.out" 2>&1 &
    sleep 1.5
    echo "caps: $(grep CapEff /proc/$!/status | cut -f2)"
    echo "seccomp: $(grep ^Seccomp: /proc/$!/status | cut -f2)"
    "$IPSD" status > "$OUT/status.out"; echo "running: $?"
    wait %1
    "$IPSD" status >> "$OUT/status.out"; echo "stopped: $?"
''')


@pytest.mark.parametrize("mode", ["alert", "block"])
def test_status_and_what_the_sensor_gives_up(tmp_path, mode):
    out, run, log = _flood(tmp_path, STATUS, IPS_MODE=mode)
    said = dict(line.split(": ") for line in out.splitlines())
    assert (said["running"], said["stopped"]) == ("0", "2"), out + run
    assert said["seccomp"] == "2"
    assert (int(said["caps"], 16) & (1 << 12 | 1 << 13) == 0) == (mode == "alert")
    assert log.count("[INFO] Health: ok; mode " + mode + " on lo") == 2


ODD = textwrap.dedent('''
    set -u
    ip link add veth0 type veth peer name veth1
    ip link set veth0 up; ip link set veth1 up
    IPS_INTERFACE=veth1 "$IPSD" run --rules "$RULES" --seconds 4 > "$OUT/run.out" 2>&1 &
    sleep 1.5
    python3 "$OUT/odd.py"
    wait %1; echo "exit: $?"
''')


ODD_FRAMES = textwrap.dedent('''
    from scapy.all import (Dot1Q, Ether, ICMP, IP, IPv6, IPv6ExtHdrDestOpt, IPv6ExtHdrFragment,
                           Raw, TCP, UDP, fragment, fragment6, sendp)
    from scapy.layers.ipsec import AH
    eth = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")
    bad = Raw(b"GET /?q=1 union select 1 HTTP/1.1")
    v4 = lambda n: IP(src=f"192.0.2.{n}", dst="192.0.2.1")
    v6 = IPv6(src="2001:db8::9", dst="2001:db8::1")
    tcp = TCP(sport=4000, dport=80, flags="PA")
    frames = [
        eth / v4(11) / tcp / bad,
        eth / Dot1Q(vlan=7) / v4(12) / tcp / bad,
        eth / v6 / IPv6ExtHdrDestOpt() / tcp / bad,
        eth / v4(13) / TCP(sport=4000, dport=80, flags="A"),
        # The attack is in the first piece; the second has no ports.
        *(eth / f for f in fragment(v4(14) / UDP(sport=4000, dport=80) / Raw(bad.load + b"x" * 200),
                                    fragsize=120)),
        *(eth / f for f in fragment6(IPv6(src="2001:db8::10", dst="2001:db8::1")
                                     / IPv6ExtHdrFragment() / UDP(sport=4000, dport=80)
                                     / Raw(bad.load + b"x" * 1500), 1280)),
        eth / Dot1Q(vlan=7) / Dot1Q(vlan=8) / v4(17) / tcp / bad,
        eth / v4(18) / AH(nh=6, payloadlen=1, icv=b"") / tcp / bad,
        # A TCP header cut short, sent as if it were whole.
        eth / v4(15) / Raw(bytes(tcp)[:10]),
        eth / v4(16) / ICMP() / bad,
    ]
    frames[-2][IP].proto = 6
    sendp(frames, iface="veth0", verbose=False)
''')


def test_vlan_extension_headers_and_fragments_are_seen_and_counted(tmp_path):
    pytest.importorskip("scapy.all")
    (tmp_path / "odd.py").write_text(ODD_FRAMES)
    out, run, log = _flood(tmp_path, ODD)
    assert "exit: 0" in out, run
    for src in ("192.0.2.11", "192.0.2.12", "192.0.2.14", "192.0.2.17", "192.0.2.18",
                "2001:db8::9", "2001:db8::10"):
        assert f"SRC_IP: {src} " in log, (src, run)
    n = _summary(run)
    assert n["fragments"] >= 2 and n["empty"] >= 1 and n["unparsed"] >= 1, n
    assert n["unaccounted"] == 0


def test_a_link_without_vlan_tags_says_so_and_keeps_the_rest(tmp_path):
    out, run, log = _flood(tmp_path, IPS_INTERFACE="any")
    assert "exit: 0" in out, run
    assert "[WARNING] Limited capture on this link: VLAN-tagged frames are not seen (" in log
    assert "[ALERT]" in log


SPRAY = textwrap.dedent('''
    set -u
    ip link set lo up
    for i in $(seq 1 250); do ip addr add 198.51.100.$i/32 dev lo; done
    ip addr add 192.0.2.1/32 dev lo; ip addr add 192.0.2.9/32 dev lo
    IPS_EXTRA_PORTS=8080 "$IPSD" run --rules "$RULES" --seconds 7 > "$OUT/run.out" 2>&1 &
    python3 "$OUT/server.py" >"$OUT/server.out" 2>&1 &
    sleep 1.5
    python3 -c "
    import socket, time
    socks = []
    for i in range(1, 251):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('198.51.100.%d' % i, 0))
        socks.append(s)
    end = time.time() + 3.5
    while time.time() < end:
        for s in socks:
            s.sendto(b'GET /?q=1 union select 1 HTTP/1.1', ('192.0.2.1', 80))
        time.sleep(0.05)
    " &
    sleep 1.5
    python3 "$OUT/client.py" 4 192.0.2.9 192.0.2.1 3
    wait %1; echo "exit: $?"
    kill %2
''')


def test_a_spray_of_other_sources_does_not_hide_a_real_connection(tmp_path):
    (tmp_path / "client.py").write_text(CLIENT)
    (tmp_path / "server.py").write_text(SERVER)
    out, run, log = _flood(tmp_path, SPRAY)
    assert "exit: 0" in out, run
    assert log.count("| SRC_IP: 192.0.2.9 |") == 3, out
    assert _summary(run)["inspected"] == _told(log)



UNTOLD = textwrap.dedent('''
    set -u
    ip link set lo up
    "$IPSD" run --rules "$RULES" --seconds 5 > "$OUT/run.out" 2>&1 &
    sleep 1.5
    python3 -c "
    import socket, time
    for i in range(6000):  # each address once, so nothing can be folded
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(('127.1.%d.%d' % (i // 250, i % 250 + 1), 0))
        s.sendto(b'GET /?q=1 union select 1 HTTP/1.1', ('127.0.0.1', 80))
        s.close()
        time.sleep(0.002 if i % 10 == 0 else 0)
    "
    wait %1; echo "exit: $?"
''')


def test_alerts_that_no_line_mentions_are_a_warning(tmp_path):
    out, run, log = _flood(tmp_path, UNTOLD)
    assert "exit: 0" in out, run
    assert re.search(r"\[WARNING\] Health: .*alert\(s\) over the limit and not in the log", log), log[-2000:]


FAULT = textwrap.dedent('''
    set -u
    ip link set lo up
    "$IPSD" run --rules "$RULES" --seconds 5 > "$OUT/run.out" 2>&1 &
    sleep 1.5
    python3 -c "
    import socket, sys, time
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.sendto(sys.argv[1].encode(), ('127.0.0.1', 80))
    if sys.argv[1] == 'PANIC-WORKER':
        s.sendto(b'GET /?q=1 union select 1 HTTP/1.1', ('127.0.0.1', 80))
    if sys.argv[1] == 'STALL-WORKER':
        for i in range(1000):  # paced, so the kernel's buffer keeps up
            s.sendto(b'x' * 60000, ('127.0.0.1', 80))
            time.sleep(0.002 if i % 10 == 0 else 0)
    " "$PAYLOAD"
    wait %1; echo "exit: $?"
''')


@pytest.mark.skipif("IPSD_FAULT_BIN" not in os.environ,
                    reason="IPSD_FAULT_BIN: an ipsd built with --features live,fault")
@pytest.mark.parametrize("payload,code,says", [
    ("PANIC-WORKER", "0", "NOT INSPECTED: 1 packet(s)"),
    ("KILL-WORKER", "3", "ipsd is stopping: ips-worker-0 died"),
    ("KILL-BLOCKER", "3", "ipsd is stopping: the blocker thread died"),
    ("KILL-SIEM", "3", "ipsd is stopping: the SIEM thread died"),
    ("KILL-CAPTURE", "3", "ipsd is stopping: capture thread panicked"),
])
def test_a_dead_thread_ends_the_sensor_and_a_bad_packet_does_not(tmp_path, payload, code, says):
    out, run, log = _flood(tmp_path, FAULT, Path(os.environ["IPSD_FAULT_BIN"]), PAYLOAD=payload,
                           IPS_MODE="block", IPS_SIEM_EMIT="1", SOC_INGEST_PORT="9")
    assert f"exit: {code}" in out, run
    assert says in log, log
    if code == "0":
        assert "[ALERT]" in log, "the packet after the panic is still inspected"


@pytest.mark.skipif("IPSD_FAULT_BIN" not in os.environ, reason="see above")
def test_waiting_packets_are_limited_by_bytes(tmp_path):
    """60 MB arrives while the only worker is busy, far below the packet limit."""
    out, run, log = _flood(tmp_path, FAULT, Path(os.environ["IPSD_FAULT_BIN"]),
                           PAYLOAD="STALL-WORKER", IPS_QUEUE_MAXSIZE="100000")
    assert "exit: 0" in out, run
    n = _summary(run)
    assert n["queue_dropped"] > 0 and n["unaccounted"] == 0, n
    assert n["inspected"] <= (32 << 20) // 60_000 + 2, n


def test_block_mode_needs_the_right_to_block(tmp_path):
    if not shutil.which("setpriv"):
        pytest.skip("setpriv not installed")
    env = {"PATH": os.environ["PATH"], "IPS_MODE": "block", "IPS_SIEM_EMIT": "0",
           "IPS_LOG_FILE": str(tmp_path / "ips.log")}
    proc = subprocess.run(["unshare", "-n", "setpriv", "--inh-caps=-net_admin",
                           "--bounding-set=-net_admin", str(IPSD), "run", "--rules", str(RULES),
                           "--seconds", "1"], env=env, capture_output=True, text=True, timeout=30)
    assert proc.returncode == 2 and "CAP_NET_ADMIN" in proc.stderr, proc.stdout + proc.stderr


def test_a_reader_that_goes_away_does_not_cost_the_last_report(tmp_path):
    script = STATUS.replace('> "$OUT/run.out" 2>&1 &', '2>/dev/null | head -n 1 > "$OUT/run.out" &')
    script = script.replace("--seconds 3", "").replace(
        "wait %1", "pkill -TERM -f \"^$IPSD run\"; sleep 1")
    script = "\n".join(line for line in script.splitlines() if "/proc/" not in line)
    out, run, log = _flood(tmp_path, script)
    assert "running: 0" in out and "stopped: 2" in out, out
    assert log.count("Health: ok") == 2


SPOOF = textwrap.dedent('''
    set -u
    ip link set lo up; ip addr add 192.0.2.1/32 dev lo; ip addr add 192.0.2.9/32 dev lo
    iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
    python3 "$OUT/server.py" >"$OUT/server.out" 2>&1 &
    for _ in $(seq 50); do [ -e "$OUT/server.ready" ] && break; sleep 0.1; done
    # The operator's admin session: a real, long-lived flow from 192.0.2.9.
    python3 -c "
    import socket, time
    l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    l.bind(('192.0.2.1', 2222)); l.listen()
    c = socket.socket(); c.bind(('192.0.2.9', 0)); c.connect(('192.0.2.1', 2222))
    a, _ = l.accept(); c.sendall(b'hello'); a.recv(5); a.sendall(b'ok'); c.recv(2)
    time.sleep(12)
    " &
    sleep 0.5
    "$IPSD" run --rules "$RULES" --seconds 6 > "$OUT/run.out" 2>&1 &
    sleep 1.5
    # Off-path forgery "from" the operator's address: ACK set, no handshake.
    python3 -c "
    from scapy.all import IP, TCP, Raw, send, conf
    for i in range(8):
        send(IP(src='192.0.2.9', dst='192.0.2.1') / TCP(sport=45000 + i, dport=8080, flags='PA', seq=1000, ack=1000)
             / Raw(b'GET /?q=1 union select 1 HTTP/1.1\\\\r\\\\n\\\\r\\\\n'), verbose=False)
    "
    sleep 1
    echo "list: $("$IPSD" list | tail -n +2 | tr -d ' ' | tr '\\n' ' ')"
    wait %3; echo "exit: $?"
    kill %1 %2 2>/dev/null
''')


def test_forged_acks_from_an_address_with_a_live_flow_do_not_block(tmp_path):
    """Review finding 1: the conntrack check used to accept *any* flow from
    the source address. The operator's address always has one (admin SSH,
    the SIEM pull), so forged ACKs "from" it carrying a signature got the
    operator firewalled off the box. The check now names the exact flow and
    requires [ASSURED]."""
    pytest.importorskip("scapy.all")
    (tmp_path / "server.py").write_text(SERVER)
    env = {"PATH": os.environ["PATH"], "IPSD": str(IPSD), "RULES": str(RULES),
           "OUT": str(tmp_path), "IPS_MODE": "block", "IPS_SIEM_EMIT": "0",
           "IPS_EXTRA_PORTS": "8080", "IPS_FIREWALL": "ipset",
           "IPS_LOG_FILE": str(tmp_path / "ips.log")}
    proc = subprocess.run(["unshare", "-n", "bash", "-c", SPOOF], env=env, capture_output=True,
                          text=True, timeout=60)
    log = (tmp_path / "ips.log").read_text() if (tmp_path / "ips.log").exists() else ""
    run = (tmp_path / "run.out").read_text()
    assert log.count("[ALERT]") >= 5, proc.stdout + proc.stderr + run
    assert "[BLOCK]" not in log, log
    assert "possible spoofed source" in log, log
    assert "exit: 0" in proc.stdout, run
