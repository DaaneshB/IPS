"""ips-eval: measure the sensor offline. Pcap in, events out, numbers with error bars.

    ips-eval build [--siem-root ..] [--out eval-out] [--check]
        Write the labelled pcap corpus (see tools/eval_corpus.py). --check
        rebuilds into a temp dir instead and compares against the committed
        docs/eval/MANIFEST.json.

    ips-eval score --items FILE.items.jsonl --events FILE.jsonl
        Join events to labelled items by (src_ip, src_port) and print counts.
        `ipsd replay --pcap FILE --events FILE.jsonl` writes the events.

    ips-eval baseline [--siem-root ..] [--out eval-out]
        build + replay + score for every corpus; write docs/EVAL_BASELINE.md
        and pin what was measured in docs/eval/MANIFEST.json.

`baseline` needs ipsd: `cargo build --release` in ipsd/, or IPSD_BIN.

Event format, one JSON object per line, one line per packet with a payload,
and one more for a connection that ends with a finding:
    {"src_ip": str, "src_port": int, "dst_port": int, "blockable": bool,
     "rules": [rule name, ...]}        # empty list: inspected, nothing matched
"""
from __future__ import annotations

import argparse
import json
import math
import os
import platform
import subprocess
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

IPS_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(IPS_ROOT))

from tools import eval_corpus

RULES = IPS_ROOT / "Configurations" / "rules.json"
MANIFEST = IPS_ROOT / "docs" / "eval" / "MANIFEST.json"
BASELINE_DOC = IPS_ROOT / "docs" / "EVAL_BASELINE.md"
#: The headline counts of the last baseline, so the next one can show what
#: changed. Committed next to the manifest.
RESULTS = IPS_ROOT / "docs" / "eval" / "RESULTS.json"


def find_ipsd() -> Path | None:
    """IPSD_BIN, else the release build in ipsd/."""
    named = os.environ.get("IPSD_BIN")
    if named:
        return Path(named) if Path(named).is_file() else None
    exe = "ipsd.exe" if os.name == "nt" else "ipsd"
    built = IPS_ROOT / "ipsd" / "target" / "release" / exe
    return built if built.is_file() else None


def replay(pcap: Path, events: Path) -> dict:
    """`ipsd replay` on one pcap: writes the events, returns the timing.

    Every IPS_* setting is left out of its environment, so the numbers are
    those of the defaults whatever the caller's shell has set."""
    ipsd = find_ipsd()
    if ipsd is None:
        raise SystemExit("ipsd is not built: cargo build --release in ipsd/, or set IPSD_BIN")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("IPS_", "SOC_INGEST_"))}
    done = subprocess.run([str(ipsd), "replay", "--pcap", str(pcap), "--events", str(events),
                           "--rules", str(RULES)], capture_output=True, text=True, env=env)
    if done.returncode != 0:
        raise RuntimeError(f"ipsd replay failed: {done.stderr.strip()}")
    timing = json.loads(done.stderr.strip().splitlines()[-1])
    return {k: timing[k] for k in ("packets", "payloads", "seconds", "match_seconds")}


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


def render_baseline(manifest: dict, results: dict, timing: dict, host: dict,
                    previous: dict | None = None) -> str:
    L = ["# IPS evaluation baseline", "",
         "Generated by `ips-eval baseline`. Do not edit by hand; re-run it. "
         "Every later change to detection is reported against these numbers.", "",
         "**Every corpus below is synthetic.** None of it is captured traffic. The "
         "numbers say how the sensor behaves on these inputs; they are not a "
         "real-world detection or false-positive rate. Intervals are 95% Wilson "
         "score intervals, so a 0 out of 2,000 still shows how high the true rate "
         "could plausibly be.", ""]
    L += render_change(previous, headline(results))
    L += ["## Detection", "",
          "| Corpus | Label | Flagged / items | Rate | 95% interval |",
          "|---|---|---|---|---|"]
    for name in eval_corpus.ATTACK_CORPORA + eval_corpus.BENIGN_CORPORA:
        r = results[name]
        L.append(f"| {name} | {r['label']} | {r['flagged']} / {r['items']} | "
                 f"{_pct(r['rate'])} | {_row_ci(r)} |")
    L += ["", "For attack corpora the rate is detection; for benign corpora it is the "
          "false-positive rate.", "",
          "## Evasion variants", "",
          "The HTTP attack vectors, each sent five ways.", "",
          "| Variant | Flagged / items | Rate | 95% interval | Expected today |",
          "|---|---|---|---|---|"]
    expected = {
        "plain": "same as attack-vectors",
        "percent-encoded": "caught: payloads are decoded once",
        "upper-case": "caught: matching is case-folded",
        "double-encoded": "mostly missed, by design: decoded once, never recursively; "
                          "caught only where a keyword has nothing to encode",
        "split-segments": "caught: the sensor follows the connection",
    }
    for name, v in results["evasion"]["variants"].items():
        rate = v["flagged"] / v["items"] if v["items"] else 0.0
        L.append(f"| {name} | {v['flagged']} / {v['items']} | {_pct(rate)} | "
                 f"{_row_ci(v)} | {expected.get(name, '')} |")
    L += ["", "## Where the misses and false positives are", ""]
    av = results["attack-vectors"]
    L.append(f"- attack-vectors missed {av['items'] - av['flagged']}: "
             + "; ".join(f"`{m}`" for m in av["missed"]) + ".")
    for name in eval_corpus.BENIGN_CORPORA:
        if results[name]["top_rules"]:
            rules = ", ".join(f"{rule} ({count})" for rule, count in results[name]["top_rules"])
            L.append(f"- {name} false positives by rule: {rules}.")

    n = timing["payloads"]
    L += ["", "## Throughput", "",
          f"Host: {host['platform']}, {host['cpus']} CPUs. Measured {host['date']}. "
          "Numbers from different hosts are not comparable.", "",
          "| Measurement, 1 thread | Payloads | Seconds | Rate |",
          "|---|---|---|---|"]
    for what, key in (("Parse the frame, follow the connection, match", "seconds"),
                      ("Follow the connection and match", "match_seconds")):
        L.append(f"| {what} | {n:,} | {timing[key]:.4f} | {n / timing[key]:,.0f} payloads/s |")
    L += ["", "Reading the pcap and capturing are not included. Single run; expect a few "
          "percent of noise.", "",
          "## Corpora", "",
          "| Corpus | Items | Packets | How it was made |",
          "|---|---|---|---|"]
    for name, c in manifest["corpora"].items():
        L.append(f"| {name} | {c['items']:,} | {c['packets']:,} | {c['source']} |")
    L += ["", "Pinned by `docs/eval/MANIFEST.json` (input and pcap SHA-256s). "
          "`ips-eval build --check` verifies them.", ""]
    return "\n".join(L)


# --- CLI ---------------------------------------------------------------------

def _host() -> dict:
    return {
        "platform": f"{platform.system()} {platform.machine()}",
        "cpus": os.cpu_count(),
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


def baseline(siem_root: Path, out: Path, label: str | None) -> str:
    """Measure every corpus and write docs/EVAL_BASELINE.md; returns its text."""
    manifest = eval_corpus.build(siem_root, IPS_ROOT, out)
    results, timing = {}, Counter()
    for name in manifest["corpora"]:
        events = out / f"{name}.events.jsonl"
        timing.update(replay(out / f"{name}.pcap", events))
        results[name] = score(eval_corpus.read_items(out / f"{name}.items.jsonl"),
                              read_events(events))
    previous = json.loads(RESULTS.read_text(encoding="utf-8")) if RESULTS.exists() else None
    doc = render_baseline(manifest, results, timing, _host(), previous)
    if label:
        RESULTS.write_text(json.dumps({"label": label, "counts": headline(results)},
                                      indent=2, sort_keys=True) + "\n",
                           encoding="utf-8", newline="\n")
    BASELINE_DOC.write_text(doc, encoding="utf-8", newline="\n")
    # Last: a test takes the manifest as proof that these inputs were measured.
    _write_manifest(manifest)
    return doc


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="ips-eval", description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    corpus = argparse.ArgumentParser(add_help=False)
    corpus.add_argument("--siem-root", type=Path, default=IPS_ROOT.parent)
    corpus.add_argument("--out", type=Path, default=IPS_ROOT / "eval-out")

    b = sub.add_parser("build", parents=[corpus], help="write the labelled pcap corpus")
    b.add_argument("--check", action="store_true",
                   help="rebuild and compare with docs/eval/MANIFEST.json; write nothing")
    s = sub.add_parser("score", help="score events against labelled items")
    s.add_argument("--items", type=Path, required=True)
    s.add_argument("--events", type=Path, required=True)
    bl = sub.add_parser("baseline", parents=[corpus],
                        help="build, replay, score everything; write the doc")
    bl.add_argument("--label", help="name this baseline and record it as the one the next "
                    "run compares against; without it the comparison point stays where it was")
    args = ap.parse_args(argv)

    if args.cmd == "score":
        result = score(eval_corpus.read_items(args.items), read_events(args.events))
        print(json.dumps({k: v for k, v in result.items() if k != "missed"}, indent=2))
    elif args.cmd == "baseline":
        print(baseline(args.siem_root, args.out, args.label))
    elif args.check:
        problems = check_manifest(args.siem_root)
        for p in problems:
            print(f"DRIFT  {p}")
        print("manifest matches" if not problems else f"{len(problems)} difference(s)")
        return 1 if problems else 0
    else:
        for name, c in eval_corpus.build(args.siem_root, IPS_ROOT, args.out)["corpora"].items():
            print(f"{name:<18} {c['items']:>5} items {c['packets']:>6} packets")
        print(f"wrote {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
