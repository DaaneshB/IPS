"""Watch one running labctl target with ipsd, in alert mode.

    python tools/watch_lab.py juice-shop

ipsd runs in a Linux container that shares the target's network, so it sees
the target's traffic and nothing else on this computer. It is the program
the VPS runs. Needs Docker, and the target running: `labctl up juice-shop`,
from https://github.com/DaaneshB/CLI_lab.

ipsd prints its log lines. This script shows them and adds them to --log,
which `soc-ingest tail` (started by the SIEM's run-stack) reads. Start
run-stack without traffic, so that only one ipsd writes to that log. Ctrl+C
stops ipsd; the target keeps running.
"""
from __future__ import annotations

import argparse
import json
import re
import shutil
import signal
import subprocess
import sys
import time
from collections.abc import Iterable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import TextIO

IPS_ROOT = Path(__file__).resolve().parents[1]
RULES = IPS_ROOT / "Configurations" / "rules.json"
IMAGE = "ipsd"

#: What the SIEM reads. ipsd prints a banner as well, which is not for the log.
LOG_LINE = re.compile(r"\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\.\d{3}\] \[[A-Z]+\] ")


def default_log() -> Path:
    """Where run-stack looks, if this checkout is inside the SIEM's."""
    siem = IPS_ROOT.parent
    return (siem if (siem / "soc_core").is_dir() else IPS_ROOT) / "ips_events.log"


def extra_ports(published: dict, rules: list[dict]) -> str:
    """IPS_EXTRA_PORTS: the target's TCP ports that no rule covers, read as
    HTTP. Juice Shop's 3000 is one; without this ipsd would ignore it."""
    covered = {port for rule in rules for port in rule["ports"]}
    ports = sorted(int(p.removesuffix("/tcp")) for p in published if p.endswith("/tcp"))
    return ",".join(str(p) for p in ports if p not in covered)


def in_local_time(line: str) -> str:
    """ipsd's clock is on UTC in its container; the SIEM reads the log in this
    computer's time."""
    then = datetime.fromisoformat(line[1:24]).replace(tzinfo=timezone.utc).astimezone()
    return f"[{then:%Y-%m-%d %H:%M:%S}{line[20:]}"


def run_command(container: str, ports: str) -> list[str]:
    # The two capabilities are the image's; in alert mode ipsd gives up both
    # once its capture is open.
    return ["docker", "run", "--rm", "--name", f"ipsd-{container}",
            "--network", f"container:{container}",
            "--cap-drop", "ALL", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
            "-e", "IPS_MODE=alert", "-e", "IPS_INTERFACE=eth0", "-e", "IPS_SIEM_EMIT=0",
            "-e", f"IPS_EXTRA_PORTS={ports}", IMAGE]


def relay(lines: Iterable[str], log: TextIO, screen: TextIO) -> None:
    for line in lines:
        if LOG_LINE.match(line):
            line = in_local_time(line)
            log.write(line)
            log.flush()
        screen.write(line)
        screen.flush()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("target", help="the target's name in labctl, such as juice-shop")
    ap.add_argument("--log", type=Path, default=default_log(), help="default: %(default)s")
    args = ap.parse_args(argv)
    container, watcher = f"labctl-{args.target}", f"ipsd-labctl-{args.target}"
    if not shutil.which("docker"):
        print("docker not found: install Docker Desktop and start it", file=sys.stderr)
        return 1

    found = subprocess.run(
        ["docker", "inspect", "--format", "{{json .NetworkSettings.Ports}}", container],
        capture_output=True, text=True, check=False)
    published = json.loads(found.stdout) if found.returncode == 0 else None
    if not published:
        why = found.stderr.strip() or "it is stopped, or publishes no port"
        print(f"cannot watch {container}: {why}\n"
              f"With Docker running, start it with: labctl up {args.target}",
              file=sys.stderr)
        return 1

    # Every time: quick when nothing changed, and never an old ipsd.
    print("building the ipsd image (minutes the first time)", flush=True)
    if subprocess.run(["docker", "build", "--quiet", "-t", IMAGE, "-f", "ipsd/Dockerfile", "."],
                      cwd=IPS_ROOT, check=False).returncode:
        return 1

    rules = json.loads(RULES.read_text(encoding="utf-8"))
    command = run_command(container, extra_ports(published, rules))
    remove = ["docker", "rm", "--force", watcher]
    # Left over if an earlier window was closed without Ctrl+C.
    subprocess.run(remove, capture_output=True, check=False)
    print(f"writing to {args.log}", flush=True)
    with args.log.open("a", encoding="utf-8", newline="\n") as log, subprocess.Popen(
            command, stdout=subprocess.PIPE, text=True, encoding="utf-8", errors="replace") as ipsd:
        # Ctrl+C only asks ipsd to stop: its last lines are still to come.
        signal.signal(signal.SIGINT, lambda *_: subprocess.Popen(
            ["docker", "stop", watcher], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        try:
            # In a thread: Windows acts on Ctrl+C only between two reads, and
            # ipsd can be silent for 10 seconds.
            with ThreadPoolExecutor(1) as pool:
                relayed = pool.submit(relay, ipsd.stdout, log, sys.stdout)
                while not relayed.done():
                    time.sleep(0.2)
            relayed.result()
            code = ipsd.wait()
        finally:
            subprocess.run(remove, capture_output=True, check=False)
    if code:
        print(f"ipsd ended (exit code {code}). If the target was stopped or restarted, "
              "start this again.", file=sys.stderr)
    return code


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("stopped")
