"""The dashboard is read-only. Nothing in it mutates anything.

This file used to test an injection route: `POST /api/inject` took a
caller-chosen source address and appended `[ALERT]` and `[BLOCK]` lines to
ips_events.log, unauthenticated and enabled by default. The SIEM then stored
those lines as events reading action=Denied, disposition=Blocked,
confidence=High, with a firewall_rule naming a DROP that was never installed.
The only marker was the word "(injected)" inside a free-text message, and no
consumer filtered on it -- so "how many of my detections were actually
enforced", the question the alert/block distinction exists to answer, could
not be answered.

The route is gone. `tools/traffic_simulator.py` produces realistic traffic
through the same matcher and threshold logic without writing fiction into the
log this project calls its forensic record.

What remains is the assertion the old file ended with, strengthened: it used
to allow exactly one write route, and now allows none.
"""
from __future__ import annotations


def test_the_dashboard_has_no_write_routes():
    """No route may mutate anything -- not IPS config, not firewall state,
    and not the event log. Asserted over the real URL map rather than by
    reading the source, so a route added later is caught whatever it is
    called."""
    import dashboard.app as app_module

    write_rules = []
    for rule in app_module.app.url_map.iter_rules():
        methods = (rule.methods or set()) - {"HEAD", "OPTIONS"}
        if methods - {"GET"}:
            write_rules.append(f"{sorted(methods)} {rule}")
    assert write_rules == [], f"unexpected write routes: {write_rules}"


def test_the_injector_module_is_gone():
    """Deleted, not merely unrouted. Leaving the module importable invites
    someone to wire it back up without the reasoning above."""
    import importlib.util

    assert importlib.util.find_spec("dashboard.injector") is None
