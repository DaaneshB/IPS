"""Print the configuration the IPS_* environment produces, as JSON.

The Python half of `ipsd config --dump`: tests/test_rust_parity.py runs both
under the same environment and compares the two documents, so the Rust
sensor reads every variable with the same defaults and refuses the same bad
values with the same message.

    python -m tools.config_dump

Prints {"error": "..."} and exits 1 when the configuration refuses to load.
Run in a fresh process: Configurations.config reads the environment once,
at import.
"""
from __future__ import annotations

import json
import os
import sys


def dump() -> dict:
    import Configurations.config as config

    return {
        "interface_override": os.environ.get("IPS_INTERFACE") or None,
        "log_file": config.LOG_FILE,
        "mode": config.MODE,
        "confirm_block": os.environ.get("IPS_CONFIRM_BLOCK", "").strip() in ("1", "yes", "true"),
        "threshold_count": config.THRESHOLD_COUNT,
        "threshold_window_seconds": config.THRESHOLD_WINDOW_SECONDS,
        "allowed_nets": sorted({str(n) for n in config.ALLOWED_NETS}),
        "heartbeat_seconds": config.HEARTBEAT_SECONDS,
        "block_timeout_seconds": config.BLOCK_TIMEOUT_SECONDS,
        "block_max": config.BLOCK_MAX,
        "conntrack_check": config.CONNTRACK_CHECK,
        "decode_payloads": config.DECODE_PAYLOADS,
        "firewall": config.FIREWALL_BACKEND,
        "num_workers": config.NUM_WORKERS,
        "queue_maxsize": config.QUEUE_MAXSIZE,
        "extra_ports": [list(e) for e in config.EXTRA_PORTS],
        "monitored_ports": config.MONITORED_PORTS,
        "bpf_filter": config.BPF_FILTER,
        "siem_emit": os.environ.get("IPS_SIEM_EMIT", "1") != "0",
        "siem_host": os.environ.get("SOC_INGEST_HOST", "127.0.0.1"),
        "siem_port": os.environ.get("SOC_INGEST_PORT", "5140"),
    }


def main() -> int:
    try:
        doc = dump()
    except (ValueError, RuntimeError) as e:
        print(json.dumps({"error": str(e)}))
        return 1
    print(json.dumps(doc))
    return 0


if __name__ == "__main__":
    sys.exit(main())
