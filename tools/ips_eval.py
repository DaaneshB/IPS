"""ips-eval: measure the sensor offline. Pcap in, events out, numbers with error bars.

    ips-eval build [--siem-root ..] [--out eval-out] [--check]
        Write the labelled pcap corpus (see tools/eval_corpus.py) and its
        manifest. --check rebuilds into a temp dir and compares against the
        committed docs/eval/MANIFEST.json.

    ips-eval run --pcap FILE [--events OUT.jsonl] [--engine python|ipsd]
        Replay a pcap through the Python sensor's own extraction and matcher
        (Handling.sniffer.extract_packet + check_packet_all) and write one event
        per inspected packet. Any engine that writes this format can be
        scored. `--engine ipsd` runs the Rust sensor's `ipsd replay` instead
        (built with `cargo build --release` in ipsd/, or named by IPSD_BIN).

    ips-eval score --items FILE.items.jsonl --events FILE.jsonl
        Join events to labelled items by (src_ip, src_port) and print counts.

    ips-eval baseline [--siem-root ..] [--out eval-out]
        build + run + score for every corpus, plus two throughput runs, and
        write docs/EVAL_BASELINE.md. When the Rust ipsd binary is built, it
        replays every corpus too: the baseline records whether its events
        are identical to Python's and adds its throughput row.

Event format, one JSON object per line, one line per packet the sensor
inspected (a packet with a payload). `ipsd` following connections adds one for
a connection that ends with a finding:
    {"src_ip": str, "src_port": int, "dst_port": int, "blockable": bool,
     "rules": [rule name, ...]}        # empty list: inspected, nothing matched

Safety: the evaluator forces IPS_MODE=alert, IPS_SIEM_EMIT=0 and a temporary
IPS_LOG_FILE before the sensor is imported, so it can never touch the
firewall, the SIEM, or the real event log.
"""
from __future__ import annotations

import argparse
import contextlib
import io
import json
import math
import os
import platform
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path

IPS_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(IPS_ROOT))

from tools import eval_corpus

MANIFEST = IPS_ROOT / "docs" / "eval" / "MANIFEST.json"
BASELINE_DOC = IPS_ROOT / "docs" / "EVAL_BASELINE.md"
#: The headline counts of the last baseline, so the next one can show what
#: changed. Committed next to the manifest.
RESULTS = IPS_ROOT / "docs" / "eval" / "RESULTS.json"



def find_ipsd() -> Path | None:
    """The Rust sensor's binary: IPSD_BIN, else the release build in ipsd/."""
    named = os.environ.get("IPSD_BIN")
    if named:
        return Path(named)
    exe = "ipsd.exe" if os.name == "nt" else "ipsd"
    built = IPS_ROOT / "ipsd" / "target" / "release" / exe
    return built if built.is_file() else None


def run_ipsd(pcap: Path, binary: Path | None = None,
             follow: bool = False) -> tuple[list[dict], dict]:
    """`ipsd replay` on one pcap: the same events and timing keys as
    `run_python`. Runs with the sandboxed environment (alert mode, no SIEM,
    a temporary log), which `ipsd replay` reads the way the Python sensor
    does -- and replay never blocks in any mode.

    `follow` is how `ipsd run` works: it follows connections and finds what
    is split over packets. Without it every packet stands alone, which is what
    the Python sensor does and what parity is measured on."""
    binary = binary or find_ipsd()
    if binary is None:
        raise FileNotFoundError("ipsd is not built: cargo build --release in IPS/ipsd, "
                                "or set IPSD_BIN")
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "events.jsonl"
        proc = subprocess.run(
            [str(binary), "replay", "--pcap", str(pcap), "--events", str(out),
             "--rules", str(IPS_ROOT / "Configurations" / "rules.json"),
             *([] if follow else ["--no-reassembly"])],
            capture_output=True, text=True, cwd=IPS_ROOT, env=os.environ.copy(),
        )
        if proc.returncode != 0:
            raise RuntimeError(f"ipsd replay failed: {proc.stderr.strip()}")
        events = read_events(out)
    stats = json.loads(proc.stderr.strip().splitlines()[-1])
    return events, {k: stats[k] for k in ("packets", "payloads", "seconds", "match_seconds")}


# --- Statistics --------------------------------------------------------------

def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for k successes in n trials.

    Wilson rather than the normal approximation because the interesting
    rates here sit at 0% and 100%, where the normal interval collapses to
    zero width and claims a certainty the sample size does not support:
    0 false positives in 2,000 is consistent with a true rate up to ~0.19%.
    """
    if n == 0:
        return 0.0, 1.0
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


# --- Running the Python sensor ----------------------------------------------

def _sandbox_env(log_dir: Path) -> None:
    """Must run before Configurations.config is imported anywhere."""
    os.environ["IPS_MODE"] = "alert"
    os.environ["IPS_SIEM_EMIT"] = "0"
    os.environ["IPS_LOG_FILE"] = str(log_dir / "ips_events.eval.log")


def _sensor():
    if "Configurations.config" in sys.modules and \
            sys.modules["Configurations.config"].MODE != "alert":
        raise RuntimeError("the sensor was imported in block mode before ips-eval "
                           "could sandbox it; refusing to replay traffic")
    from Handling import sniffer
    return sniffer


def _read_packets(pcap: Path) -> list:
    from scapy.all import PcapReader
    with PcapReader(str(pcap)) as reader:
        return list(reader)


def _src_port(packet) -> int:
    from scapy.all import TCP, UDP
    if packet.haslayer(TCP):
        return int(packet[TCP].sport)
    if packet.haslayer(UDP):
        return int(packet[UDP].sport)
    return 0


def run_python(packets: list) -> tuple[list[dict], dict]:
    """Detection path, single thread: extract + match per packet, timed.

    Returns the events and timing. `seconds` covers extract_packet and
    check_packet -- the per-packet work -- not pcap reading; `match_seconds`
    is check_packet alone, so the split between parsing and matching shows.
    """
    sniffer = _sensor()
    events = []
    inspected = 0
    busy = matching = 0.0
    for packet in packets:
        t = time.perf_counter()
        item = sniffer.extract_packet(packet)
        if item is None:
            busy += time.perf_counter() - t
            continue
        payload, src_ip, dst_port, blockable, _sport = item
        m = time.perf_counter()
        rules, _ = sniffer.check_packet_all(payload, dst_port)
        done = time.perf_counter()
        busy += done - t
        matching += done - m
        inspected += 1
        events.append({
            "src_ip": src_ip, "src_port": _src_port(packet), "dst_port": int(dst_port),
            "blockable": bool(blockable), "rules": [r["name"] for r in rules],
        })
    return events, {"packets": len(packets), "payloads": inspected, "seconds": busy,
                    "match_seconds": matching}


def run_pipeline(packets: list, workers: int | None = None) -> dict:
    """Full sensor pipeline: packet_callback -> queue -> worker threads ->
    matcher -> log_event, as fast as the packets can be handed over.

    This is the number the README's throughput claim should rest on: it
    includes the queue, the GIL contention between workers, and writing
    every alert. Console output is discarded (it would dominate the run and
    is not what is being measured); the log file still gets written.
    """
    sniffer = _sensor()
    n = workers or sniffer._NUM_WORKERS
    drops_before = sniffer.dropped_packets()
    threads = [threading.Thread(target=sniffer._worker, daemon=True) for _ in range(n)]
    for t in threads:
        t.start()
    sink = io.StringIO()
    with contextlib.redirect_stdout(sink):
        start = time.perf_counter()
        for packet in packets:
            sniffer.packet_callback(packet)
        sniffer._packet_queue.join()
        elapsed = time.perf_counter() - start
        for _ in threads:
            sniffer._packet_queue.put(None)
        for t in threads:
            t.join(timeout=5)
    return {
        "packets": len(packets), "seconds": elapsed, "workers": n,
        "dropped": sniffer.dropped_packets() - drops_before,
        "queue_maxsize": sniffer._packet_queue.maxsize,
    }


def write_events(events: Iterable[dict], path: Path) -> None:
    with path.open("w", encoding="utf-8", newline="\n") as f:
        for e in events:
            f.write(json.dumps(e, sort_keys=True) + "\n")


def read_events(path: Path) -> list[dict]:
    with path.open(encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


# --- Scoring -----------------------------------------------------------------

def score(items: list[dict], events: list[dict]) -> dict:
    """An item is flagged if any packet of it produced at least one rule."""
    by_key: dict[str, list[dict]] = {}
    for e in events:
        by_key.setdefault(f"{e['src_ip']}:{e['src_port']}", []).append(e)

    flagged, rules_hit, unblockable_only = [], Counter(), 0
    per_variant: dict[str, list[int]] = {}
    for item in items:
        evs = by_key.get(item["key"], [])
        hits = [e for e in evs if e["rules"]]
        hit = bool(hits)
        if hit:
            flagged.append(item)
            for e in hits:
                rules_hit.update(e["rules"])
            if not any(e["blockable"] for e in hits):
                unblockable_only += 1
        v = per_variant.setdefault(item.get("variant", "plain"), [0, 0])
        v[0] += hit
        v[1] += 1

    n, k = len(items), len(flagged)
    lo, hi = wilson(k, n)
    return {
        "items": n, "flagged": k, "rate": k / n if n else 0.0, "ci95": [lo, hi],
        "label": items[0]["label"] if items else None,
        "variants": {name: {"flagged": a, "items": b, "ci95": list(wilson(a, b))}
                     for name, (a, b) in per_variant.items()},
        "top_rules": rules_hit.most_common(5),
        "flagged_only_on_unblockable": unblockable_only,
        "missed": [f"{i['source_id']} {i['payload'].splitlines()[0][:70]!r}"
                   for i in items if i not in flagged][:200]
        if items and items[0]["label"] == "attack" else [],
    }


# --- Baseline document -------------------------------------------------------

def _pct(x: float) -> str:
    return f"{100 * x:.2f}%"


def _row_ci(r: dict) -> str:
    lo, hi = r["ci95"]
    return f"{_pct(lo)} – {_pct(hi)}"


def headline(results: dict) -> dict:
    """The counts worth comparing run to run (not timings: those are per host)."""
    out = {name: [r["flagged"], r["items"]] for name, r in results.items()}
    for name, v in results.get("evasion", {}).get("variants", {}).items():
        out[f"evasion/{name}"] = [v["flagged"], v["items"]]
    return out


def render_change(previous: dict | None, current: dict) -> list[str]:
    if not previous:
        return []
    L = ["## Change since the previous baseline", "",
         f"Previous: {previous.get('label', 'unlabelled')}.", "",
         "| Corpus | Before | After |", "|---|---|---|"]
    for name, (k, n) in current.items():
        old = previous.get("counts", {}).get(name)
        before = f"{old[0]} / {old[1]}" if old else "—"
        after = f"{k} / {n}"
        if before != after:
            L.append(f"| {name} | {before} | {after} |")
    if len(L) == 6:
        L.append("| (no change) | | |")
    L.append("")
    return L


def render_baseline(manifest: dict, results: dict, detect_t: dict, pipe_t: dict,
                    host: dict, previous: dict | None = None,
                    rust: dict | None = None) -> str:
    L = []
    L.append("# IPS evaluation baseline")
    L.append("")
    L.append("Generated by `ips-eval baseline`. Do not edit by hand; re-run it. "
             "Every later change to detection is reported against these numbers.")
    L.append("")
    L.append("**Every corpus below is synthetic.** None of it is captured traffic. The "
             "numbers say how the sensor behaves on these inputs; they are not a "
             "real-world detection or false-positive rate. Intervals are 95% Wilson "
             "score intervals, so a 0 out of 2,000 still shows how high the true rate "
             "could plausibly be.")
    L.append("")
    L.extend(render_change(previous, headline(results)))
    L.append("## Detection")
    L.append("")
    L.append("| Corpus | Label | Flagged / items | Rate | 95% interval |")
    L.append("|---|---|---|---|---|")
    for name in eval_corpus.ATTACK_CORPORA + eval_corpus.BENIGN_CORPORA:
        r = results[name]
        L.append(f"| {name} | {r['label']} | {r['flagged']} / {r['items']} | "
                 f"{_pct(r['rate'])} | {_row_ci(r)} |")
    L.append("")
    L.append("For attack corpora the rate is detection; for benign corpora it is the "
             "false-positive rate.")
    L.append("")
    L.append("## Evasion variants")
    L.append("")
    L.append("The HTTP attack vectors, each sent five ways.")
    L.append("")
    L.append("| Variant | Flagged / items | Rate | 95% interval | Expected today |")
    L.append("|---|---|---|---|---|")
    expected = {
        "plain": "same as attack-vectors",
        "percent-encoded": "caught: payloads are decoded once",
        "upper-case": "caught: matching is case-folded",
        "double-encoded": "mostly missed, by design: decoded once, never recursively; caught only where a keyword has nothing to encode",
        "split-segments": "mostly missed by the Python sensor, which looks at one packet at a time; `ipsd` follows the connection, see below",
    }
    for name, v in results["evasion"]["variants"].items():
        rate = v["flagged"] / v["items"] if v["items"] else 0.0
        L.append(f"| {name} | {v['flagged']} / {v['items']} | {_pct(rate)} | "
                 f"{_pct(v['ci95'][0])} – {_pct(v['ci95'][1])} | {expected.get(name, '')} |")
    L.append("")
    L.append("## Where the misses and false positives are")
    L.append("")
    av = results["attack-vectors"]
    L.append(f"- attack-vectors missed {av['items'] - av['flagged']}: "
             + "; ".join(f"`{m}`" for m in av["missed"]) + ".")
    for name in eval_corpus.BENIGN_CORPORA:
        r = results[name]
        if r["top_rules"]:
            rules = ", ".join(f"{rule} ({count})" for rule, count in r["top_rules"])
            L.append(f"- {name} false positives by rule: {rules}.")
    L.append("")
    L.append("## Throughput (Python sensor)")
    L.append("")
    L.append(f"Host: {host['platform']}, Python {host['python']}, {host['cpus']} CPUs, "
             f"pyahocorasick {'yes' if host['ahocorasick'] else 'NO (naive fallback)'}. "
             f"Measured {host['date']}. Numbers from different hosts are not comparable.")
    L.append("")
    L.append("| Measurement | Packets | Payloads | Seconds | Rate |")
    L.append("|---|---|---|---|---|")
    L.append(f"| Detection path, 1 thread (extract + match, timed per packet) | "
             f"{detect_t['packets']:,} | {detect_t['payloads']:,} | {detect_t['seconds']:.3f} | "
             f"{detect_t['payloads'] / detect_t['seconds']:,.0f} payloads/s |")
    L.append(f"| Matcher alone (check_packet: decode + Aho-Corasick) | — | "
             f"{detect_t['payloads']:,} | {detect_t['match_seconds']:.3f} | "
             f"{detect_t['payloads'] / detect_t['match_seconds']:,.0f} payloads/s |")
    L.append(f"| Full pipeline ({pipe_t['workers']} workers: callback, queue, match, alert log) | "
             f"{pipe_t['packets']:,} | {detect_t['payloads']:,} | {pipe_t['seconds']:.3f} | "
             f"{detect_t['payloads'] / pipe_t['seconds']:,.0f} payloads/s "
             f"({pipe_t['packets'] / pipe_t['seconds']:,.0f} packets/s) |")
    L.append("")
    L.append(f"The pipeline run hands packets over as fast as possible; "
             f"{pipe_t['dropped']:,} were dropped at the queue (max size "
             f"{pipe_t['queue_maxsize']:,}). Neither number includes capture (libpcap "
             "or Npcap), and scapy has already dissected each packet while reading "
             "the pcap, so a live sensor pays for dissection on top of these figures. "
             "The gap between the first two rows is the point: per packet, the matcher "
             "is a small part of the Python sensor's cost. Single run; expect a few "
             "percent of noise.")
    L.append("")
    L.extend(render_rust(rust, detect_t))
    L.append("## Corpora")
    L.append("")
    L.append("| Corpus | Items | Packets | How it was made |")
    L.append("|---|---|---|---|")
    for name, c in manifest["corpora"].items():
        L.append(f"| {name} | {c['items']:,} | {c['packets']:,} | {c['source']} |")
    L.append("")
    L.append("Pinned by `docs/eval/MANIFEST.json` (input and pcap SHA-256s). "
             "Rebuild with `ips-eval build`; `ips-eval build --check` verifies.")
    L.append("")
    return "\n".join(L)


def render_rust(rust: dict | None, detect_t: dict) -> list[str]:
    """The Rust sensor's section: parity first, speed second."""
    L = ["## Rust sensor (ipsd)", ""]
    if rust is None:
        L += ["Not measured: `ipsd` was not built on this host "
              "(`cargo build --release` in `IPS/ipsd`).", ""]
        return L
    t = rust["timing"]
    same = not rust["differences"]
    L.append(f"`ipsd replay` on the same pcaps: {t['payloads']:,} payloads, events "
             + ("**identical** to the Python sensor's on every one." if same else
                f"**different** from the Python sensor's on {len(rust['differences'])}: "
                + "; ".join(rust["differences"][:5]) + "."))
    L.append("")
    L.append("| Measurement | Payloads | Seconds | Rate | vs Python |")
    L.append("|---|---|---|---|---|")
    L.append(f"| Detection path, 1 thread (parse frame + match) | {t['payloads']:,} | "
             f"{t['seconds']:.4f} | {t['payloads'] / t['seconds']:,.0f} payloads/s | "
             f"{(detect_t['seconds'] / t['seconds']):,.1f}x |")
    L.append(f"| Matcher alone (decode + Aho-Corasick) | {t['payloads']:,} | "
             f"{t['match_seconds']:.4f} | {t['payloads'] / t['match_seconds']:,.0f} payloads/s | "
             f"{(detect_t['match_seconds'] / t['match_seconds']):,.1f}x |")
    L.append("")
    L += render_followed(rust["followed"], t)
    L.append("Not like for like in the Rust sensor's favour: its first row includes "
             "parsing each frame from raw bytes, where Python's is handed packets scapy "
             "already dissected while reading the file. Neither includes reading the "
             "pcap or capture.")
    L.append("")
    return L


def render_followed(followed: dict, alone: dict) -> list[str]:
    """What `ipsd run` finds, following connections, beside one packet at a time."""
    L = ["The comparison above is with `--no-reassembly`. `ipsd run` follows connections "
         "as well, and what that changes is:", "",
         "| Corpus | One packet at a time | Following connections |", "|---|---|---|"]
    changed = [(name, before, after) for name, (before, after) in followed["counts"].items()
               if before != after]
    L += [f"| {name} | {a[0]} / {a[1]} | {b[0]} / {b[1]} |" for name, a, b in changed]
    if not changed:
        L.append("| (no change) | | |")
    t = followed["timing"]
    benign = [name for name, _, _ in changed if "benign" in name]
    L += ["", "The counts of every corpus not in this table are the same"
          f"{'' if benign else ', the benign ones included'}. "
          f"The detection path takes {t['seconds'] / t['payloads'] * 1e6:.1f} microseconds a "
          f"payload instead of {alone['seconds'] / alone['payloads'] * 1e6:.1f}, opening "
          "each connection included.", ""]
    return L


def compare_events(name: str, python: list[dict], rust: list[dict]) -> list[str]:
    """Where two engines' events on one corpus differ, briefly."""
    if len(python) != len(rust):
        return [f"{name}: {len(python)} events from Python, {len(rust)} from ipsd"]
    out = []
    for p, r in zip(python, rust):
        if p != r:
            out.append(f"{name} {p['src_ip']}:{p['src_port']}: {p['rules']} vs {r['rules']}")
    return out


# --- CLI ---------------------------------------------------------------------

def _host() -> dict:
    from Handling.matcher import AHOCORASICK_AVAILABLE
    return {
        "platform": f"{platform.system()} {platform.machine()}",
        "python": platform.python_version(),
        "cpus": os.cpu_count(),
        "ahocorasick": AHOCORASICK_AVAILABLE,
        "date": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
    }


def _write_manifest(manifest: dict) -> None:
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                        encoding="utf-8", newline="\n")


def check_manifest(siem_root: Path) -> list[str]:
    """Rebuild into a temp dir; return the differences from the committed manifest."""
    committed = json.loads(MANIFEST.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        fresh = eval_corpus.build(siem_root, IPS_ROOT, Path(tmp))
    problems = []
    for k, v in committed["inputs"].items():
        if fresh["inputs"].get(k) != v:
            problems.append(f"input changed: {k}")
    for name, c in committed["corpora"].items():
        f = fresh["corpora"].get(name)
        if f is None:
            problems.append(f"corpus missing: {name}")
            continue
        for field in ("items", "packets", "pcap_sha256", "items_sha256"):
            if f[field] != c[field]:
                problems.append(f"{name}: {field} differs")
    for name in fresh["corpora"]:
        if name not in committed["corpora"]:
            problems.append(f"new corpus not in manifest: {name}")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ips-eval", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    b = sub.add_parser("build", help="write the labelled pcap corpus")
    b.add_argument("--siem-root", type=Path, default=IPS_ROOT.parent)
    b.add_argument("--out", type=Path, default=IPS_ROOT / "eval-out")
    b.add_argument("--check", action="store_true",
                   help="rebuild and compare with docs/eval/MANIFEST.json; write nothing")

    r = sub.add_parser("run", help="replay a pcap through the Python sensor")
    r.add_argument("--pcap", type=Path, required=True)
    r.add_argument("--events", type=Path)
    r.add_argument("--engine", choices=("python", "ipsd"), default="python")
    r.add_argument("--follow", action="store_true",
                   help="ipsd only: follow connections, as `ipsd run` does")

    s = sub.add_parser("score", help="score events against labelled items")
    s.add_argument("--items", type=Path, required=True)
    s.add_argument("--events", type=Path, required=True)

    bl = sub.add_parser("baseline", help="build, run, score everything; write the doc")
    bl.add_argument("--siem-root", type=Path, default=IPS_ROOT.parent)
    bl.add_argument("--out", type=Path, default=IPS_ROOT / "eval-out")
    bl.add_argument("--label", help="name this baseline (e.g. 'phase 1') and record it as "
                    "the one the next run compares against; without it the comparison "
                    "point stays where it was")

    args = ap.parse_args(argv)

    if args.cmd == "build":
        if args.check:
            problems = check_manifest(args.siem_root)
            for p in problems:
                print(f"DRIFT  {p}")
            print("manifest matches" if not problems else f"{len(problems)} difference(s)")
            return 1 if problems else 0
        manifest = eval_corpus.build(args.siem_root, IPS_ROOT, args.out)
        _write_manifest(manifest)
        for name, c in manifest["corpora"].items():
            print(f"{name:<18} {c['items']:>5} items {c['packets']:>6} packets")
        print(f"wrote {args.out} and {MANIFEST.relative_to(IPS_ROOT)}")
        return 0

    if args.cmd == "score":
        result = score(eval_corpus.read_items(args.items), read_events(args.events))
        print(json.dumps({k: v for k, v in result.items() if k != "missed"}, indent=2))
        return 0

    with tempfile.TemporaryDirectory() as logs:
        _sandbox_env(Path(logs))

        if args.cmd == "run":
            if args.engine == "ipsd":
                events, timing = run_ipsd(args.pcap, follow=args.follow)
            else:
                events, timing = run_python(_read_packets(args.pcap))
            out = args.events or args.pcap.with_suffix(".events.jsonl")
            write_events(events, out)
            print(f"{timing['payloads']} payloads inspected in {timing['seconds']:.3f}s; "
                  f"events -> {out}")
            return 0

        # baseline
        manifest = eval_corpus.build(args.siem_root, IPS_ROOT, args.out)
        _write_manifest(manifest)
        results, all_packets = {}, []
        detect = {"packets": 0, "payloads": 0, "seconds": 0.0, "match_seconds": 0.0}
        for name in manifest["corpora"]:
            pcap = args.out / f"{name}.pcap"
            packets = _read_packets(pcap)
            all_packets.extend(packets)
            events, timing = run_python(packets)
            write_events(events, args.out / f"{name}.events.jsonl")
            for k in detect:
                detect[k] += timing[k]
            results[name] = score(eval_corpus.read_items(args.out / f"{name}.items.jsonl"),
                                  events)
        pipeline = run_pipeline(all_packets)
        rust = None
        if find_ipsd() is not None:
            zero = {"packets": 0, "payloads": 0, "seconds": 0.0, "match_seconds": 0.0}
            rust = {"timing": dict(zero), "differences": [],
                    "followed": {"timing": dict(zero), "counts": {}}}
            together = {}
            for name in manifest["corpora"]:
                events, timing = run_ipsd(args.out / f"{name}.pcap")
                for k in rust["timing"]:
                    rust["timing"][k] += timing[k]
                rust["differences"] += compare_events(
                    name, read_events(args.out / f"{name}.events.jsonl"), events)
                events, timing = run_ipsd(args.out / f"{name}.pcap", follow=True)
                for k in zero:
                    rust["followed"]["timing"][k] += timing[k]
                together[name] = score(
                    eval_corpus.read_items(args.out / f"{name}.items.jsonl"), events)
            before, after = headline(results), headline(together)
            rust["followed"]["counts"] = {n: [before[n], after[n]] for n in before}
        previous = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else None
        doc = render_baseline(manifest, results, detect, pipeline, _host(), previous, rust)
        if args.label:
            RESULTS.write_text(json.dumps({"label": args.label, "counts": headline(results)},
                                          indent=2, sort_keys=True) + "\n",
                               encoding="utf-8", newline="\n")
        BASELINE_DOC.write_text(doc, encoding="utf-8", newline="\n")
        (args.out / "results.json").write_text(
            json.dumps({"results": results, "detect": detect, "pipeline": pipeline,
                        "rust": rust},
                       indent=2), encoding="utf-8")
        print(doc)
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
