#!/usr/bin/env python3
"""List and remove the firewall rules this IPS installed.

    python tools/unblock.py --list            # what is blocked right now
    python tools/unblock.py 198.51.100.4      # remove one
    python tools/unblock.py --all             # remove every rule it added
    python tools/unblock.py --all --dry-run   # print the commands only

Needs the same privileges as blocking: Administrator on Windows, root
elsewhere. Reading the rules usually does not.

This exists because the IPS previously had no way to undo itself. A block is
a `netsh advfirewall` rule on Windows and survives a reboot, so one false
positive during a live capture left a permanent inbound-block rule -- against
a gateway or a resolver, quite possibly -- with nothing to list it and
nothing to remove it.
"""
from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from Handling import post_detection  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="List and remove firewall rules installed by this IPS.")
    parser.add_argument("addresses", nargs="*", help="addresses to unblock")
    parser.add_argument("--list", action="store_true",
                        help="show what is blocked and exit")
    parser.add_argument("--all", action="store_true",
                        help="unblock everything this IPS blocked")
    parser.add_argument("--dry-run", action="store_true",
                        help="print the commands without running them")
    args = parser.parse_args(argv)

    if not (args.list or args.all or args.addresses):
        parser.error("give an address, --all, or --list")

    if not post_detection._IS_WINDOWS:
        # Whatever IPS_FIREWALL says here: a service has its own settings.
        print("note: blocks in ipsd's nftables table are not shown or removed "
              "here; use `ipsd list` and `ipsd unblock`", file=sys.stderr)

    try:
        blocked = post_detection.list_blocked()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        print("  reading firewall rules may need elevated privileges",
              file=sys.stderr)
        return 2

    if args.list:
        if not blocked:
            print("nothing blocked by this IPS")
        else:
            print(f"{len(blocked)} address(es) blocked by this IPS:")
            for address in blocked:
                print(f"  {address}")
        return 0

    targets = blocked if args.all else args.addresses
    if not targets:
        print("nothing to unblock")
        return 0

    if args.dry_run:
        for address in targets:
            for command in post_detection._unblock_commands(address):
                print("  " + " ".join(command))
        return 0

    removed = absent = 0
    failed: list[str] = []
    for address in targets:
        try:
            if post_detection.unblock_ip(address):
                removed += 1
                print(f"  unblocked {address}")
            else:
                absent += 1
                print(f"  no rule for {address}")
        except RuntimeError as exc:
            failed.append(address)
            print(f"  FAILED {address}: {exc}", file=sys.stderr)

    print(f"{removed} removed, {absent} already absent, {len(failed)} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
