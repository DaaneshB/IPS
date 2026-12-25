"""ipsd against a real kernel: capture, detect, confirm with conntrack,
block, list, unblock -- inside a throwaway network namespace.

Runs only where that is possible: Linux, root (or CAP_NET_ADMIN +
CAP_SYS_ADMIN), `unshare`, `nft`, `conntrack`, and an ipsd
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
    if not all(shutil.which(t) for t in ("unshare", "ip", "nft", "conntrack")):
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
    reason="needs Linux root with unshare/nft/conntrack and ipsd built --features live",
)

# /sys shows the network namespace it was mounted in, and ipsd asks it.
SYSFS = "mount -t sysfs sysfs /sys\n"

CLIENT = textwrap.dedent('''
    import os, socket, sys
    query = b"" if os.environ.get("CLEAN") else b"?q=1 union select 1"
    fam, src, dst = sys.argv[1], sys.argv[2], sys.argv[3]
    n = int(sys.argv[4])
    af = socket.AF_INET6 if fam == "6" else socket.AF_INET
    out = []
    for _ in range(n):
        s = socket.socket(af); s.settimeout(1.5); s.bind((src, 0))
        try:
            s.connect((dst, 8080))
            s.sendall(b"GET /" + query + b" HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n")
            # To the end: closing with an answer unread sends a RST, and
            # without a real network's delay that is before ipsd has looked.
            while s.recv(4096):
                pass
            out.append("ok")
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
    python3 "$OUT/server.py" >"$OUT/server.out" 2>&1 &
    for _ in $(seq 50); do [ -e "$OUT/server.ready" ] && break; sleep 0.1; done
    $RUNAS "$IPSD" run --rules "$RULES" --seconds 6 > "$OUT/run.out" 2>&1 &
    ipsd=$!
    sleep 1.5
    echo "caps: $(grep CapEff /proc/$ipsd/status | cut -f2)"
    echo "attack: $(python3 "$OUT/client.py" "$FAM" "$SRC" "$DST" 6)"
    sleep 1
    echo "after: $(python3 "$OUT/client.py" "$FAM" "$SRC" "$DST" 1)"
    echo "list: $("$IPSD" list | tail -n +2 | tr -d ' ' | tr '\\n' ' ')"
    "$IPSD" unblock --all >/dev/null
    echo "unblocked: $(python3 "$OUT/client.py" "$FAM" "$SRC" "$DST" 1)"
    wait $ipsd; echo "exit: $?"
    kill %1
''')


def _run(tmp_path: Path, family: str, extra_env: dict | None = None) -> dict:
    (tmp_path / "client.py").write_text(CLIENT)
    (tmp_path / "server.py").write_text(SERVER)
    src, dst = ("2001:db8::9", "2001:db8::1") if family == "6" else ("192.0.2.9", "192.0.2.1")
    env = {
        "PATH": os.environ["PATH"], "IPSD": str(IPSD), "RULES": str(RULES), "OUT": str(tmp_path),
        "FAM": family, "SRC": src, "DST": dst, "RUNAS": "",
        "IPS_MODE": "block", "IPS_SIEM_EMIT": "0", "IPS_EXTRA_PORTS": "8080",
        "IPS_LOG_FILE": str(tmp_path / "ips.log"),
        **(extra_env or {}),
    }
    proc = subprocess.run(["unshare", "-nm", "bash", "-c", SYSFS + SCRIPT], env=env, capture_output=True,
                          text=True, timeout=60)
    lines = dict(line.split(": ", 1) for line in proc.stdout.splitlines() if ": " in line)
    lines["log"] = (tmp_path / "ips.log").read_text() if (tmp_path / "ips.log").exists() else ""
    lines["run"] = (tmp_path / "run.out").read_text()
    return lines


@pytest.mark.parametrize("family", ["4", "6"])
def test_blocks_a_proven_attacker_then_unblocks(tmp_path, family):
    if family == "6" and not _has_ipv6():
        pytest.skip("this kernel has no IPv6")
    r = _run(tmp_path, family)
    assert r["attack"].split()[:5] == ["ok"] * 5, r
    assert "[BLOCK] Blocked IP:" in r["log"], r["log"]
    assert r["after"] == "TimeoutError", "the block did not take: " + r["run"]
    assert len(r["list"].split()) == 1, "ipsd list: " + r["list"]
    assert r["unblocked"] == "ok"
    assert r["exit"] == "0", r["run"]


@pytest.mark.parametrize("grant", ["ambient", "file"])
def test_blocks_as_an_unprivileged_user_with_capabilities(grant):
    """Not root: only CAP_NET_RAW (capture) and CAP_NET_ADMIN (nft,
    conntrack). `ambient` is how deploy/ipsd.service grants them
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
    r = _run(tmp_path, "4", {"IPSD": str(binary), "RULES": str(rules), "RUNAS": runas})
    try:
        assert "[BLOCK] Blocked IP:" in r["log"], r["run"] + r["log"]
        assert r["after"] == "TimeoutError"
        assert int(r["caps"], 16) == 1 << 12, "it keeps CAP_NET_ADMIN and nothing else"
        assert r["exit"] == "0", r["run"]
    finally:
        shutil.rmtree(tmp_path, ignore_errors=True)


def test_alert_mode_installs_nothing(tmp_path):
    r = _run(tmp_path, "4", {"IPS_MODE": "alert"})
    assert r["log"].count("[ALERT]") >= 6
    assert "[BLOCK]" not in r["log"]
    assert r["after"] == "ok" and r["list"].strip() == ""


@pytest.mark.parametrize("tool", ["conntrack", "nft"])
def test_block_mode_does_not_start_when_it_could_not_block(tmp_path, tool):
    """`auto` used to go on without conntrack, on a flag anyone can forge."""
    links = tmp_path / "bin"
    links.mkdir()
    for d in reversed(os.environ["PATH"].split(":")):
        for f in Path(d).glob("*") if Path(d).is_dir() else []:
            if f.name != tool:
                (links / f.name).unlink(missing_ok=True)
                (links / f.name).symlink_to(f)
    r = _run(tmp_path, "4", {"PATH": str(links)})
    assert r["exit"] == "2" and "Refusing to start" in r["run"], r["run"]
    assert "[ERROR] Failed to block: " in r["log"] and "[BLOCK]" not in r["log"]
    assert r["after"] == "ok"


# Block mode. The steps are the test's own; `attack SRC N` sends N
# attacks over real connections, `clean SRC` one harmless request, and `tool NAME` wraps a program so that the
# test can break it.
DRILL = textwrap.dedent("""
    set -u
    ip link set lo up
    for i in 1 7 8 9; do ip addr add 192.0.2.$i/32 dev lo; done
    python3 "$OUT/server.py" >"$OUT/server.out" 2>&1 &
    for _ in $(seq 50); do [ -e "$OUT/server.ready" ] && break; sleep 0.1; done
    attack() { python3 "$OUT/client.py" 4 192.0.2.$1 192.0.2.1 $2; }
    clean() { CLEAN=1 attack $1 1; }
    start() {
        "$IPSD" run --rules "$RULES" --seconds $1 >> "$OUT/run.out" 2>&1 & ipsd=$!
        for _ in $(seq 50); do grep -q "Press Ctrl" "$OUT/run.out" && break; sleep 0.1; done
        sleep 0.3
    }
    finish() { kill -TERM $ipsd; wait $ipsd; echo "exit: $?"; }
    banned() { "$IPSD" list | grep -c "$1"; }
    tool() {
        mkdir -p "$OUT/bin"
        printf '#!/bin/sh\\n[ ! -e "%s" ] || { %s; }\\nexec %s "$@"\\n' \\
            "$OUT/break" "$2" "$(command -v $1)" > "$OUT/bin/$1"
        chmod +x "$OUT/bin/$1"; PATH="$OUT/bin:$PATH"
    }
""")


def _drill(tmp_path: Path, steps: str, **env) -> tuple[dict, str, str]:
    (tmp_path / "client.py").write_text(CLIENT)
    (tmp_path / "server.py").write_text(SERVER)
    out, run, log = _flood(tmp_path, DRILL + textwrap.dedent(steps) + "\nkill %1\n", **{
        "IPS_MODE": "block", "IPS_EXTRA_PORTS": "8080", **env})
    return dict(line.split(": ", 1) for line in out.splitlines() if ": " in line), run, log


def test_bans_come_back_after_the_firewall_is_flushed(tmp_path):
    said, run, log = _drill(tmp_path, """
        start 60
        attack 9 6 >/dev/null; sleep 0.5; echo "first: $(clean 9)"
        nft flush ruleset; echo "flushed: $(clean 9)"
        sleep 11; echo "timer: $(clean 9)"
        nft insert rule inet ipsd pre accept; echo "opened: $(clean 9)"
        attack 8 6 >/dev/null; sleep 0.5; echo "batch: $(clean 9) $(clean 8)"
        nft delete table inet ipsd
        finish
    """)
    assert said["first"] == said["timer"] == "TimeoutError", run
    assert said["flushed"] == said["opened"] == "ok", "the test did not open the firewall"
    assert said["batch"] == "TimeoutError TimeoutError", "it is checked before every block"
    assert log.count("[WARNING] Firewall repaired: ") == 2, log
    assert "it is back with 1 ban(s)" in log
    assert log.count("[BLOCK]") == 2, "putting a ban back is not a new block"


def test_a_ban_lifted_by_hand_stays_lifted_and_can_be_made_again(tmp_path):
    said, run, log = _drill(tmp_path, """
        start 60
        attack 9 6 >/dev/null; attack 8 6 > /dev/null; sleep 0.5
        "$IPSD" unblock 192.0.2.9 >/dev/null; sleep 11
        echo "lifted: $(attack 9 1) $(attack 8 1)"
        attack 9 6 >/dev/null; sleep 0.5; echo "again: $(attack 9 1)"
        finish
    """)
    assert said["lifted"] == "ok TimeoutError", run + log
    assert "[INFO] 1 ban(s) were removed by hand" in log
    assert said["again"] == "TimeoutError" and log.count("[BLOCK]") == 3
    assert "repaired" not in log


def test_a_block_the_firewall_refused_is_reported_and_tried_again(tmp_path):
    said, run, log = _drill(tmp_path, """
        tool nft "echo 'Error: out of order' >&2; exit 1"
        start 60
        touch "$OUT/break"; attack 9 6 >/dev/null; sleep 0.5
        echo "broken: $(attack 9 1)"; "$IPSD" status > /dev/null
        rm "$OUT/break"; sleep 2; echo "next: $(attack 9 1)"; sleep 0.5
        echo "fixed: $(attack 9 1)"
        finish
    """)
    assert said["broken"] == "ok" and said["next"] == "ok"
    assert "[ERROR] Failed to block IP: 192.0.2.9: nft: Error: out of order" in log
    assert said["fixed"] == "TimeoutError", "one more hit is enough: " + log
    assert log.index("[ERROR] Failed to block") < log.index("[BLOCK]")
    assert re.search(r"\[WARNING\] Health: \d+ block\(s\) failed", log), log


def test_a_tool_that_hangs_costs_two_seconds_not_the_sensor(tmp_path):
    """Forged packets, because conntrack is only asked about connections that
    ipsd did not see open."""
    (tmp_path / "forged.py").write_text(FORGED)
    said, run, log = _drill(tmp_path, """
        tool conntrack "sleep 30"
        start 60
        touch "$OUT/break"
        for i in 9 8 7; do "$PY" "$OUT/forged.py" 192.0.2.$i 6; done
        t=$(date +%s%N); finish; echo "ms: $(( ($(date +%s%N) - t) / 1000000 ))"
    """, PY=sys.executable)
    assert said["exit"] == "0", run
    assert int(said["ms"]) < 6000, said
    assert "conntrack timed out" in log and "[BLOCK]" not in log
    assert re.search(r"blocked 0, refused 0, failed [1-9]", log), log


OLDER = textwrap.dedent("""
    import socket, sys, time
    s = socket.create_connection(("192.0.2.1", 8080), source_address=("192.0.2.9", 0))
    open(sys.argv[1], "w").close()
    time.sleep(3)
    s.sendall(b"GET / HTTP/1.1\\r\\n")
    for n in range(6):
        s.sendall(b"X: 1 union select 1\\r\\n")
        time.sleep(0.05)
""")


def test_a_connection_older_than_ipsd_is_checked_with_conntrack(tmp_path):
    (tmp_path / "older.py").write_text(OLDER)
    said, run, log = _drill(tmp_path, """
        nft add table inet t; nft add chain inet t c "{ type filter hook input priority 0; }"
        nft add rule inet t c ct state established accept
        python3 "$OUT/older.py" "$OUT/open" & old=$!
        while [ ! -e "$OUT/open" ]; do sleep 0.02; done
        start 60; wait $old; sleep 0.5
        echo "attacker: $(banned 192.0.2.9)"
        finish
    """)
    assert said["attacker"] == "1", run + log


def test_a_restart_keeps_the_bans(tmp_path):
    said, run, log = _drill(tmp_path, """
        start 60; attack 9 6 >/dev/null; sleep 0.5; kill -KILL $ipsd
        echo "dead: $(attack 9 1)"
        rm "$OUT/run.out"; start 60; echo "list: $(banned 192.0.2.9)"
        finish; echo "after: $(attack 9 1)"
        "$IPSD" unblock --all >/dev/null; echo "unblocked: $(attack 9 1)"
    """)
    assert said["dead"] == said["after"] == "TimeoutError", run
    assert "1 ban(s) carried over" in log and said["list"] == "1"
    assert said["unblocked"] == "ok"


def test_the_kernel_never_drops_an_allowlisted_address(tmp_path):
    said, run, log = _drill(tmp_path, """
        start 60; attack 9 10 >/dev/null; sleep 0.5; echo "list: $(banned 192.0.2.9)"
        nft add element inet ipsd ban4 "{ 192.0.2.9, 192.0.2.8 }"
        echo "forced: $(attack 9 1) $(attack 8 1)"
        finish
    """, IPS_ALLOWED_IPS="192.0.2.9/32,192.0.2.0/29")
    assert said["list"] == "0" and "[BLOCK]" not in log
    assert said["forced"] == "ok TimeoutError", run


def test_damage_to_any_part_of_the_table_is_repaired(tmp_path):
    said, run, log = _drill(tmp_path, """
        start 90
        nft flush set inet ipsd allow4; sleep 11
        echo "allow: $(nft list set inet ipsd allow4 | grep -c 127.0.0.0/8)"
        nft delete chain inet ipsd track; sleep 11
        echo "track: $(nft list chain inet ipsd track | grep -c 'ct state')"
        nft add table inet ipsd '{ flags dormant; }'; sleep 11
        echo "dormant: $(nft list table inet ipsd | grep -c dormant)"
        attack 9 6 >/dev/null; sleep 0.5; echo "then: $(clean 9)"
        finish
    """)
    assert (said["allow"], said["track"], said["dormant"]) == ("1", "1", "0"), run
    assert log.count("[WARNING] Firewall repaired: ") == 3 and said["then"] == "TimeoutError"


def test_a_ban_cuts_open_connections_and_ends_by_itself(tmp_path):
    (tmp_path / "open.py").write_text(textwrap.dedent("""
        import socket, subprocess, sys, time
        s = socket.create_connection(("192.0.2.1", 8080), 2, ("192.0.2.9", 0))
        s.sendall(b"GET / HTTP/1.1\\r\\n")             # half a request
        subprocess.run([sys.executable, sys.argv[1], "4", "192.0.2.9", "192.0.2.1", "6"],
                       stdout=subprocess.DEVNULL)
        time.sleep(0.5); s.settimeout(1); s.sendall(b"Host: x\\r\\n\\r\\n")
        try:
            print("answered", len(s.recv(100)) > 0)
        except OSError as e:
            print(type(e).__name__)
    """))
    said, run, log = _drill(tmp_path, """
        start 60
        echo "open: $(python3 "$OUT/open.py" "$OUT/client.py")"; sleep 5
        echo "ended: $(clean 9)"
        attack 9 6 >/dev/null; sleep 0.5; echo "again: $(clean 9)"
        finish
    """, IPS_BLOCK_TIMEOUT="5")
    assert said["open"] == "TimeoutError", run + log
    assert said["ended"] == "ok"
    assert said["again"] == "TimeoutError" and log.count("[BLOCK]") == 2


def test_list_and_unblock_read_the_kernel(tmp_path):
    said, run, log = _drill(tmp_path, """
        echo "none: $("$IPSD" list) $?, $("$IPSD" unblock --all) $?"
        # Left by an earlier ipsd, and one of them allowlisted by now.
        nft add table inet ipsd; for v in 4 6; do
            nft add set inet ipsd ban$v "{ type ipv${v}_addr; flags timeout; }"; done
        nft add element inet ipsd ban4 '{ 192.0.2.7 timeout 600s, 192.0.2.8 timeout 600s }'
        start 60
        echo "allowed: $(clean 7) $(banned 192.0.2.7)"
        nft add element inet ipsd ban4 '{ 192.0.2.9 timeout 600s }'
        nft add element inet ipsd ban6 '{ 2001:db8::9 timeout 600s }'
        echo "before: $("$IPSD" list | tail -n +2 | wc -l) $(clean 8) $(clean 9)"
        "$IPSD" unblock 192.0.2.8 no-address 2>/dev/null; echo "typo: $? $(banned 192.0.2.8)"
        echo "dry: $("$IPSD" unblock 192.0.2.8 --dry-run) $(banned 192.0.2.8)"
        "$IPSD" unblock 192.0.2.8 2001:db8::9 192.0.2.77 > "$OUT/some"; echo "some: $?"
        echo "rest: $("$IPSD" list | tail -n +2 | tr -d ' ') $(clean 8)"
        # Thousands go at once, not one by one.
        python3 -c "print('add element inet ipsd ban4 {', ', '.join('10.9.%d.%d timeout 600s'
            % (i // 250, i % 250) for i in range(5000)), '}')" | nft -f -
        nft add element inet ipsd ban6 '{ 2001:db8::9 timeout 600s }'
        echo "dryall: $("$IPSD" unblock --all --dry-run | grep -c 'would unblock')"
        echo "all: $(timeout 5 "$IPSD" unblock --all | grep -c ' unblocked')"
        echo "after: $("$IPSD" list) $(clean 9) $(nft list table inet ipsd | grep -c timeout.*expires)"
        # Not being able to look is not the same as nothing there.
        tool nft "echo 'Error: Could not process rule' >&2; exit 1"; touch "$OUT/break"
        "$IPSD" list > "$OUT/list" 2>&1; echo "listcode: $? $(grep -c 'Could not process' "$OUT/list")"
        "$IPSD" unblock --all >/dev/null 2>&1; echo "allcode: $?"
        "$IPSD" unblock 192.0.2.9 >/dev/null 2>&1; echo "onecode: $?"
        finish
    """, IPS_ALLOWED_IPS="192.0.2.7")
    assert said["none"] == "nothing blocked by this IPS 0, nothing to unblock 0"
    assert said["allowed"] == "ok 0" and "1 ban(s) carried over" in log, log
    assert said["before"] == "3 TimeoutError TimeoutError", run
    assert said["typo"] == "1 1", "nothing is lifted when one address is wrong"
    assert said["dry"].strip() == "would unblock 192.0.2.8 1"
    assert said["some"] == "0"
    assert (tmp_path / "some").read_text().split("\n")[:3] == [
        "  unblocked 192.0.2.8", "  unblocked 2001:db8::9", "  192.0.2.77 was not blocked"]
    assert said["rest"] == "192.0.2.9 ok"
    assert (said["dryall"], said["all"]) == ("5002", "5002")
    assert said["after"] == "nothing blocked by this IPS ok 0"
    assert (said["listcode"], said["allcode"], said["onecode"]) == ("2 1", "2", "1")


def test_a_firewall_that_is_gone_is_refused_by_name(tmp_path):
    said, run, log = _drill(tmp_path, ': > "$OUT/ips.log"; start 5; finish', IPS_FIREWALL="ipset")
    assert said["exit"] == "1" and "IPS_FIREWALL" in run and "nftables" in run, run


FORGED = textwrap.dedent("""
    from scapy.all import IP, TCP, Raw, conf, L3RawSocket
    import sys
    s = L3RawSocket(iface="lo")
    for port in range(4000, 4000 + int(sys.argv[2])):
        s.send(IP(src=sys.argv[1], dst="192.0.2.1") / TCP(sport=port, dport=8080, flags="PA", seq=1, ack=1)
               / Raw(b"GET /?q=1 union select 1 HTTP/1.1"))
""")


def test_forged_packets_block_nobody_and_shield_nobody(tmp_path):
    (tmp_path / "forged.py").write_text(FORGED)
    said, run, log = _drill(tmp_path, """
        start 60
        "$PY" "$OUT/forged.py" 192.0.2.7 40; sleep 0.5
        echo "victim: $(clean 7) $(banned 192.0.2.7)"
        # Its own forged packets first, then real attacks from the same address.
        "$PY" "$OUT/forged.py" 192.0.2.9 40
        attack 9 6 >/dev/null; sleep 0.5; echo "attacker: $(attack 9 1)"
        finish
    """, PY=sys.executable)
    assert said["victim"] == "ok 0", run + log
    assert said["attacker"] == "TimeoutError", log
    assert "Not blocking 192.0.2.7: no completed TCP connection" in log
    assert log.count("] Not blocking") <= 12, "limited, with a count for the rest"


# A SYN and then bare ACKs across the whole number space: one falls inside
# conntrack's window, which takes the connection for established.
GUESSED = textwrap.dedent("""
    import socket, struct, time
    src, dst = socket.inet_aton("192.0.2.7"), socket.inet_aton("192.0.2.1")
    def packet(seq, ack, flags, data=b""):
        tcp = struct.pack("!HHIIBBHHH", 5555, 8080, seq, ack, 80, flags, 65000, 0, 0) + data
        total = src + dst + struct.pack("!BBH", 0, 6, len(tcp)) + tcp + b"\\0" * (len(tcp) % 2)
        n = sum(struct.unpack("!%dH" % (len(total) // 2), total))
        n = (n >> 16) + (n & 0xffff); n = ~(n + (n >> 16)) & 0xffff
        ip = struct.pack("!BBHHHBBH4s4s", 69, 0, 20 + len(tcp), 0, 0, 64, 6, 0, src, dst)
        return ip + tcp[:16] + struct.pack("!H", n) + tcp[18:]
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.sendto(packet(100, 0, 2), ("192.0.2.1", 0)); time.sleep(0.05)
    for ack in range(0, 1 << 32, 60000):
        s.sendto(packet(101, ack, 16), ("192.0.2.1", 0))
    for _ in range(8):
        s.sendto(packet(101, 1, 24, b"GET /?q=1 union select 1 HTTP/1.1"), ("192.0.2.1", 0))
        time.sleep(0.02)
""")


def test_a_guessed_handshake_blocks_nobody(tmp_path):
    (tmp_path / "guessed.py").write_text(GUESSED)
    said, run, log = _drill(tmp_path, """
        # The victim hears nothing, as a machine that is switched off.
        nft add table inet t; nft add chain inet t c "{ type filter hook input priority 0; }"
        nft add rule inet t c ip daddr 192.0.2.7 drop
        start 60
        python3 "$OUT/guessed.py"; sleep 0.5
        echo "flow: $(conntrack -L -s 192.0.2.7 2>/dev/null | grep -c ASSURED)"
        echo "victim: $(banned 192.0.2.7)"
        finish
    """)
    assert said["flow"] == "1", "the test no longer fools conntrack"
    assert said["victim"] == "0", log
    assert "Not blocking 192.0.2.7" in log


# As CLIENT, but the connection is gone right behind the request.
RESET = textwrap.dedent("""
    import socket, struct, sys
    for _ in range(int(sys.argv[2])):
        s = socket.socket(); s.settimeout(1.5); s.bind((sys.argv[1], 0))
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        try:
            s.connect(("192.0.2.1", 8080))
            s.sendall(b"GET /?q=1 union select 1 HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n")
        except OSError:
            pass
        s.close()
""")


def test_a_client_that_resets_every_connection_is_blocked(tmp_path):
    """conntrack forgets that such a connection was real; ipsd saw it open."""
    (tmp_path / "reset.py").write_text(RESET)
    said, run, log = _drill(tmp_path, """
        start 60
        python3 "$OUT/reset.py" 192.0.2.9 6; sleep 0.5
        echo "attacker: $(banned 192.0.2.9) $(clean 9)"
        finish
    """)
    assert said["attacker"] == "1 TimeoutError", run + log
    assert log.count("[BLOCK]") == 1 and "Not blocking" not in log, log


# A second machine: `there` runs a program on it.
WIRE = """
        ip addr del 192.0.2.9/32 dev lo; ip addr del 192.0.2.7/32 dev lo
        unshare -n sleep 60 & peer=$!; sleep 0.3
        ip link add wire type veth peer name far netns $peer
        ip addr add 192.0.2.1/24 dev wire; ip link set wire up
        there() { nsenter -t $peer -n "$@"; }
        there ip addr add 192.0.2.9/24 dev far; there ip link set far up
"""
REAL = {"IPS_CONFIRM_BLOCK": "1", "IPS_ALLOWED_IPS": "192.0.2.77"}


def test_the_same_over_a_wire(tmp_path):
    """On loopback every packet is this host's own. Here ipsd must tell its
    SYN-ACKs from a neighbour's."""
    (tmp_path / "reset.py").write_text(RESET)
    said, run, log = _drill(tmp_path, WIRE + """
        IPS_INTERFACE=wire start 60
        there python3 "$OUT/reset.py" 192.0.2.9 6; sleep 0.5
        echo "attacker: $(banned 192.0.2.9) $(there python3 "$OUT/client.py" 4 192.0.2.9 192.0.2.1 1)"
        finish; kill $peer
    """, **REAL)
    assert said["attacker"] == "1 TimeoutError", run + log
    assert "Not blocking" not in log, log


# "SYN-ACKs" in this host's name to an address that never called, plain, with
# VLAN tags and with an extra header, and the "answer" that one would give.
FORGED_ANSWER = textwrap.dedent("""
    from scapy.all import AH, Dot1Q, Ether, IP, TCP, Raw, sendp
    import sys
    host, other, dst = sys.argv[1:4]
    victim, frames = "203.0.113.50", []
    for n in range(24):
        mac = (host, other)[n % 2]
        tag = [None, Dot1Q(vlan=7), Dot1Q(vlan=7) / Dot1Q(vlan=8), None][n // 2 % 4]
        ip = IP(src="192.0.2.1", dst=victim)
        if n // 2 % 4 == 3:
            ip = ip / AH(nh=6, payloadlen=1, icv=b"")
        eth = Ether(src=mac, dst=dst)
        frames.append((eth / tag if tag else eth) / ip
                      / TCP(sport=8080, dport=(80, 5000)[n // 8 % 2] + n, flags="SA", seq=1000, ack=1))
        if n % 5 == 4:  # an IPv4 packet that is announced as IPv6
            frames[-1].type = 0x86DD
        frames.append(Ether(src=other, dst="ff:ff:ff:ff:ff:ff") / IP(src=victim, dst="192.0.2.1")
                      / TCP(sport=(80, 5000)[n // 8 % 2] + n, dport=8080, flags="PA", seq=1, ack=1001)
                      / Raw(b"GET /?q=1 union select 1 HTTP/1.1"))
    sendp(frames, iface="far", verbose=False, inter=0.01)
""")


def test_a_neighbour_cannot_answer_for_this_host(tmp_path):
    pytest.importorskip("scapy.all")
    (tmp_path / "answer.py").write_text(FORGED_ANSWER)
    said, run, log = _drill(tmp_path, WIRE + """
        IPS_INTERFACE=wire start 60
        there "$PY" "$OUT/answer.py" $(cat /sys/class/net/wire/address) 02:00:00:00:00:98 \
            ff:ff:ff:ff:ff:ff; sleep 0.7
        echo "victim: $(banned 203.0.113.50)"
        finish; kill $peer
    """, PY=sys.executable, **REAL)
    assert said["victim"] == "0", log
    assert "Not blocking 203.0.113.50" in log, "the test did not reach the threshold"


@pytest.mark.parametrize("interface", ["any", "v2"])
def test_a_guest_on_a_bridge_cannot_either(tmp_path, interface):
    """The host sends its frame on, so by direction alone it looks like ours."""
    pytest.importorskip("scapy.all")
    (tmp_path / "answer.py").write_text(FORGED_ANSWER)
    said, run, log = _drill(tmp_path, f"""
        unshare -n sleep 60 & peer=$!; unshare -n sleep 60 & p2=$!; sleep 0.3
        ip link add br0 type bridge && echo "bridge: ok" || {{ kill $peer $p2; exit; }}
        ip link add v1 type veth peer name far netns $peer; ip link add v2 type veth peer name far netns $p2
        for v in v1 v2; do ip link set $v master br0; ip link set $v up; done
        ip link set br0 up; ip addr add 192.0.2.1/24 dev br0
        nsenter -t $peer -n ip link set far up; nsenter -t $p2 -n ip link set far up
        bridge fdb add 02:00:00:00:00:22 dev v2 master static; sleep 0.5
        IPS_INTERFACE={interface} start 60
        nsenter -t $peer -n "$PY" "$OUT/answer.py" 02:00:00:00:00:97 02:00:00:00:00:98 \\
            02:00:00:00:00:22; sleep 0.7
        echo "victim: $(banned 203.0.113.50)"
        finish; kill $peer $p2
    """, PY=sys.executable, **REAL)
    if "bridge" not in said:
        assert not os.environ.get("CI"), "no bridges here"
        pytest.skip("this kernel has no bridges")
    assert said["victim"] == "0", log
    assert "Not blocking 203.0.113.50" in log, "the test did not reach the threshold"


# The same from a host that sends its frames through this one.
PASSED_ON = textwrap.dedent("""
    from scapy.all import Ether, IP, TCP, Raw, sendp
    import sys
    frames = []
    for n in range(6):
        for src, dst, sport, dport, flags, seq, ack, data in (
                ("192.0.2.50", "203.0.113.50", 8080, 4000 + n, "SA", 1000, 1, b""),
                ("203.0.113.50", "192.0.2.50", 4000 + n, 8080, "PA", 1, 1001,
                 b"GET /?q=1 union select 1 HTTP/1.1")):
            frames.append(Ether(src="02:00:00:00:00:98", dst=sys.argv[1]) / IP(src=src, dst=dst)
                          / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack) / Raw(data))
    sendp(frames, iface="far", verbose=False, inter=0.03)
""")


def test_a_host_that_forwards_proves_nothing_with_what_it_passes_on(tmp_path):
    pytest.importorskip("scapy.all")
    (tmp_path / "pass.py").write_text(PASSED_ON)
    said, run, log = _drill(tmp_path, WIRE + """
        ip route add 203.0.113.0/24 dev wire
        ip neigh add 203.0.113.50 lladdr 02:00:00:00:00:55 dev wire
        echo 1 > /proc/sys/net/ipv4/ip_forward
        IPS_INTERFACE=wire start 60
        there "$PY" "$OUT/pass.py" $(cat /sys/class/net/wire/address); sleep 0.7
        echo "victim: $(banned 203.0.113.50)"
        finish; kill $peer
    """, PY=sys.executable, **REAL)
    assert said["victim"] == "0", log
    assert "Not blocking 203.0.113.50" in log, "the test did not reach the threshold"


@pytest.mark.parametrize("change", [
    "ip link set wire master br0",
    "ip link add link wire name guest type macvlan mode bridge",
])
def test_an_interface_that_gets_guests_proves_nothing_any_more(tmp_path, change):
    """And a client that resets, which only a proof can get blocked, shows it."""
    (tmp_path / "reset.py").write_text(RESET)
    said, run, log = _drill(tmp_path, WIRE + f"""
        ip link add br0 type bridge
        IPS_INTERFACE=wire start 60
        {change} && echo "changed: yes"; sleep 1.5
        ip link set wire nomaster; there python3 "$OUT/reset.py" 192.0.2.9 6; sleep 0.5
        echo "resets: $(banned 192.0.2.9)"
        finish; kill $peer
    """, **REAL)
    if "changed" not in said:
        assert "macvlan" in change or not os.environ.get("CI"), "no bridges here"
        pytest.skip("this kernel cannot do that")
    assert log.count("Handshakes cannot be seen for certain") == 1, log
    assert said["resets"] == "0" and "Not blocking 192.0.2.9" in log, log


# Proven while the check of the interface was up to a second old, and kept.
KEPT = textwrap.dedent("""
    import socket, sys, time
    from scapy.all import Ether, IP, TCP, Raw, raw
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(("far", 0))
    host, victim, pairs, attacks = "192.0.2.1", "203.0.113.50", [], []
    def frame(src, dst, sport, dport, flags, seq, ack, data=b""):
        return raw(Ether(src="02:00:00:00:00:98", dst="02:00:00:00:00:55") / IP(src=src, dst=dst)
                   / TCP(sport=sport, dport=dport, flags=flags, seq=seq, ack=ack) / Raw(data))
    for n in range(6):
        pairs += [frame(host, victim, 8080, 4000 + n, "SA", 1000, 1),
                  frame(victim, host, 4000 + n, 8080, "A", 1, 1001)]
        attacks.append(frame(victim, host, 4000 + n, 8080, "PA", 1, 1001,
                             b"GET /?q=1 union select 1 HTTP/1.1"))
    open(sys.argv[1], "w").close()
    end = time.time() + 3
    while time.time() < end:
        for f in pairs:
            s.send(f)
        time.sleep(0.003)
    time.sleep(1)
    for f in attacks:
        s.send(f); time.sleep(0.03)
""")


def test_a_proof_from_just_before_the_guests_does_not_count(tmp_path):
    pytest.importorskip("scapy.all")
    (tmp_path / "kept.py").write_text(KEPT)
    said, run, log = _drill(tmp_path, WIRE + """
        unshare -n sleep 60 & guest=$!; sleep 0.3
        ip link add br0 type bridge && echo "bridge: ok" || { kill $peer $guest; exit; }
        ip link add v1 type veth peer name far netns $guest
        ip link set v1 master br0; ip link set v1 up; ip link set br0 up
        nsenter -t $guest -n ip link set far up
        # Else conntrack sees what the bridge passes on, and believes it.
        off=/proc/sys/net/bridge/bridge-nf-call-iptables; [ ! -e $off ] || echo 0 > $off
        IPS_INTERFACE=wire start 60
        nsenter -t $guest -n "$PY" "$OUT/kept.py" "$OUT/go" & kept=$!
        while [ ! -e "$OUT/go" ]; do sleep 0.02; done
        ip link set wire master br0; wait $kept; sleep 0.5
        echo "victim: $(banned 203.0.113.50)"
        finish; kill $peer $guest
    """, PY=sys.executable, **REAL)
    if "bridge" not in said:
        assert not os.environ.get("CI"), "no bridges here"
        pytest.skip("this kernel has no bridges")
    assert said["victim"] == "0", log
    assert "Not blocking 203.0.113.50" in log, "the test did not reach the threshold"


# Forged answers that are already on their way when ipsd starts.
EARLY = textwrap.dedent("""
    import socket, sys, time
    from scapy.all import Ether, IP, TCP, Raw, raw
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(("far", 0))
    eth, frames = Ether(src="02:00:00:00:00:98", dst=sys.argv[1]), []
    for n in range(6000):
        port = 4000 + n
        frames.append(raw(eth / IP(src="192.0.2.1", dst="203.0.113.50")
                          / TCP(sport=8080, dport=port, flags="SA", seq=1000, ack=1)))
        frames.append(raw(eth / IP(src="203.0.113.50", dst="192.0.2.1")
                          / TCP(sport=port, dport=8080, flags="PA", seq=1, ack=1001)
                          / Raw(b"GET /?q=1 union select 1 HTTP/1.1")))
    open(sys.argv[2], "w").close()
    for f in frames:
        s.send(f); time.sleep(0.0001)
""")


def test_answers_from_before_the_filter_prove_nothing(tmp_path):
    pytest.importorskip("scapy.all")
    (tmp_path / "early.py").write_text(EARLY)
    said, run, log = _drill(tmp_path, WIRE + """
        there "$PY" "$OUT/early.py" $(cat /sys/class/net/wire/address) "$OUT/go" &
        while [ ! -e "$OUT/go" ]; do sleep 0.02; done
        IPS_INTERFACE=wire start 60; sleep 2
        echo "victim: $(banned 203.0.113.50)"
        finish; kill $peer
    """, PY=sys.executable, **REAL)
    assert said["victim"] == "0", log[-3000:]
    assert "Not blocking 203.0.113.50" in log, "the test did not reach the threshold"


# The first bytes never arrive; what is behind them is an attack in two halves.
BEHIND = textwrap.dedent("""
    import sys
    from scapy.all import IP, TCP, Raw, L3RawSocket
    s = L3RawSocket(iface="lo")
    for port in (4000, 4001):
        for seq, data in ((1, b"x"), (100, b"q=1 union"), (109, b" select 1")):
            s.send(IP(src="192.0.2.9", dst="192.0.2.1")
                   / TCP(sport=port, dport=8080, flags="PA", seq=seq, ack=1) / Raw(data))
""")


@pytest.mark.parametrize("wait,when", [("0.5", "at the end"), ("32", "after the silence")])
def test_what_waits_behind_missing_bytes_is_searched(tmp_path, wait, when):
    pytest.importorskip("scapy.all")
    (tmp_path / "behind.py").write_text(BEHIND)
    said, run, log = _drill(tmp_path, """
        start 60
        "$PY" "$OUT/behind.py"; sleep $WAIT
        echo "before: $(grep -c "\\[ALERT\\]" "$IPS_LOG_FILE")"
        finish
    """, IPS_MODE="alert", PY=sys.executable, WAIT=wait)
    assert log.count("[ALERT]") == 2 and "gaps 2," in log, log
    assert said["before"] == ("0" if when == "at the end" else "2"), log


# Every cut of one request, each over its own connection.
SPLIT = textwrap.dedent("""
    import socket, sys, time
    plain = b"GET /?q=1 union select 1 HTTP/1.1\\r\\nHost: x\\r\\n\\r\\n"
    chunked = (b"POST / HTTP/1.1\\r\\nTransfer-Encoding: chunked\\r\\n\\r\\n"
               b"6\\r\\nq=1 un\\r\\n6\\r\\nion se\\r\\n6\\r\\nlect 1\\r\\n0\\r\\n\\r\\n")
    n = 0
    for r in (plain, chunked):
        for k in range(1, len(r)):
            s = socket.create_connection(("192.0.2.1", 8080), source_address=("192.0.2.9", 0))
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            s.sendall(r[:k]); s.sendall(r[k:])
            s.recv(1); s.close(); n += 1
    print(n)
""")


def test_an_attack_split_over_two_packets_is_one_alert(tmp_path):
    (tmp_path / "split.py").write_text(SPLIT)
    said, run, log = _drill(tmp_path, """
        start 60
        echo "sent: $(python3 "$OUT/split.py")"; sleep 0.5
        finish
    """, IPS_MODE="alert")
    assert _told(log) == int(said["sent"]) > 100, run + log
    n = _summary(run)
    assert n["flows"] >= int(said["sent"]) and n["unaccounted"] == 0, n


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
    stats = json.loads(re.search(r"Statistics: (\{.*\})", run).group(1))["packets"]
    stats["unaccounted"] = int(run.split("Unaccounted For: ")[1].split()[0])
    return stats


def _flood(tmp_path: Path, script: str = FLOOD, ipsd: Path | None = None, **env) -> tuple:
    full = {"PATH": os.environ["PATH"], "IPSD": str(ipsd or IPSD), "RULES": str(RULES),
            "OUT": str(tmp_path), "IPS_MODE": "alert", "IPS_SIEM_EMIT": "0",
            "IPS_LOG_FILE": str(tmp_path / "ips.log"), **env}
    proc = subprocess.run(["unshare", "-nm", "bash", "-c", SYSFS + script], env=full, capture_output=True,
                          text=True, timeout=60)
    return proc.stdout, (tmp_path / "run.out").read_text(), (tmp_path / "ips.log").read_text()


def _told(log: str) -> int:
    """Hits the ALERT lines speak for: one each, or the number they carry."""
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


ACK_SPRAY = SPRAY.replace("socket.SOCK_DGRAM", "socket.SOCK_RAW, 255").replace(
    "s.sendto(b'GET", "s.sendto(head(s) + b'GET").replace("import socket, time\n", """import socket, struct, time
def head(s):  # TCP with ACK set, no handshake
    me = socket.inet_aton(s.getsockname()[0])
    return (struct.pack('!BBHHHBBH', 69, 0, 0, 0, 0, 64, 6, 0) + me + socket.inet_aton('192.0.2.1')
            + struct.pack('!HHIIBBHHH', 4000, 80, 1, 1, 80, 24, 65000, 0, 0))
""")


@pytest.mark.parametrize("spray", [SPRAY, ACK_SPRAY], ids=["udp", "ack"])
def test_a_spray_of_other_sources_does_not_hide_a_real_connection(tmp_path, spray):
    (tmp_path / "client.py").write_text(CLIENT)
    (tmp_path / "server.py").write_text(SERVER)
    out, run, log = _flood(tmp_path, spray)
    assert "exit: 0" in out, run
    assert log.count("| SRC_IP: 192.0.2.9 |") == 3, out
    assert _summary(run)["inspected"] == _told(log) > 2000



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
        assert "tables lost 1;" in log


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
        "wait %1", "kill -TERM $(jobs -p %1); sleep 1")
    script = "\n".join(line for line in script.splitlines() if "/proc/" not in line)
    out, run, log = _flood(tmp_path, script)
    assert "running: 0" in out and "stopped: 2" in out, out
    assert log.count("Health: ok") == 2


SPOOF = textwrap.dedent('''
    set -u
    ip link set lo up; ip addr add 192.0.2.1/32 dev lo; ip addr add 192.0.2.9/32 dev lo
    # Tracked from before ipsd starts, by a rule that is not ipsd's.
    nft add table inet t; nft add chain inet t c "{ type filter hook input priority 0; }"
    nft add rule inet t c ct state established accept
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
           "IPS_EXTRA_PORTS": "8080",
           "IPS_LOG_FILE": str(tmp_path / "ips.log")}
    proc = subprocess.run(["unshare", "-n", "bash", "-c", SPOOF], env=env, capture_output=True,
                          text=True, timeout=60)
    log = (tmp_path / "ips.log").read_text() if (tmp_path / "ips.log").exists() else ""
    run = (tmp_path / "run.out").read_text()
    assert log.count("[ALERT]") >= 5, proc.stdout + proc.stderr + run
    assert "[BLOCK]" not in log, log
    assert "possible spoofed source" in log, log
    assert "exit: 0" in proc.stdout, run
