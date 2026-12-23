from __future__ import annotations

import time
from typing import Any, Callable, Optional
from urllib.parse import unquote, unquote_plus


def normalize_payload(text: str) -> str:
    """The searchable form of a payload: raw, plus percent-decoded once.

    The same rule as the SIEM's `soc_core.detect.evaluate.normalize_request`
    and socd's normalizer, copied rather than imported because this sensor
    must run with soc_core absent. Before it, the IPS matched raw bytes only,
    so `union+select` and `%3Cscript%3E` walked past signatures the SIEM and
    socd both caught on the same request.

    Once, not recursively: `%2525` -> `%25` -> `%` would have the matcher
    inspect a string the client never sent. Both forms are kept, joined by a
    newline (which no pattern spans), because a literal `%` is sometimes the
    signal.

    KNOWN GAP: whitespace variants (`union%0aselect`, `union/**/select`)
    still evade a literal `union select`. The SIEM evaluator has the same
    gap, so the two stay in agreement; closing it means patterns that are
    not literals.
    """
    if not text or ("%" not in text and "+" not in text):
        return text
    try:
        decoded = unquote_plus(text)
    except Exception:  # noqa: BLE001 - malformed encoding must not kill matching
        try:
            decoded = unquote(text)
        except Exception:  # noqa: BLE001
            decoded = text
    if decoded == text:
        return text
    return f"{text}\n{decoded}"

# The distribution is named `pyahocorasick`; the module it installs is named
# `ahocorasick`. This imported the distribution name, which never exists as a
# module -- so AHOCORASICK_AVAILABLE was False on every machine this has ever
# run on, including ones where the dependency was installed and importable.
#
# The IPS therefore advertised O(n+z) Aho-Corasick multi-pattern matching in
# its README and its startup banner while always running the naive fallback.
# Nothing errored: `pip install pyahocorasick` succeeds, and the try/except
# turned the wrong name into a silent downgrade.
try:
    import ahocorasick
    AHOCORASICK_AVAILABLE = True
except ImportError:  # pragma: no cover - exercised by the fallback tests
    ahocorasick = None
    AHOCORASICK_AVAILABLE = False


class PatternMatcher:
    """Aho-Corasick automaton for O(n+z) multi-pattern matching.

    Extracted from sniffer so tests exercise the production class directly
    without pulling in scapy or other capture-side dependencies.
    """

    def __init__(
        self,
        rules: list[dict[str, Any]],
        on_error: Optional[Callable[[str], None]] = None,
        decode: bool = True,
    ) -> None:
        self.rules = rules
        #: Match the percent-decoded form too (see `normalize_payload`).
        self.decode = decode
        self._folded_patterns: list[str] = [r["pattern"].casefold() for r in rules]
        self.use_ahocorasick = AHOCORASICK_AVAILABLE
        self.automaton = None
        self._on_error = on_error

        if self.use_ahocorasick:
            self.automaton = ahocorasick.Automaton()
            for idx, rule in enumerate(rules):
                pattern = self._folded_patterns[idx]
                if not pattern:
                    # An empty needle matches at every position; skip it so it
                    # can't swamp detection or corrupt the automaton.
                    continue
                self.automaton.add_word(pattern, (idx, rule))
            self.automaton.make_automaton()

    def find_matches(self, payload: str, dst_port: int) -> tuple[Optional[dict], float]:
        """The first rule that matches (earliest-ending pattern), or None."""
        rules, elapsed = self._scan(payload, dst_port, first_only=True)
        return (rules[0] if rules else None), elapsed

    def find_all_matches(self, payload: str, dst_port: int) -> tuple[list[dict], float]:
        """Every rule that matches, each once, in order of where its pattern
        ends in the payload. The first entry is what `find_matches` returns.

        One packet carrying a multi-stage attempt (a traversal that reads a
        credential file, say) used to report only the first rule; the second
        was invisible to the log, the SIEM and the evaluation numbers.
        """
        return self._scan(payload, dst_port, first_only=False)

    def _scan(self, payload: str, dst_port: int, *, first_only: bool) -> tuple[list[dict], float]:
        detection_start = time.time()
        found: list[dict] = []
        seen: set[int] = set()

        try:
            if self.decode:
                payload = normalize_payload(payload)
            payload_folded = payload.casefold()

            if self.use_ahocorasick:
                assert self.automaton is not None
                for _, (idx, rule) in self.automaton.iter(payload_folded):
                    if idx in seen or dst_port not in rule["ports"]:
                        continue
                    seen.add(idx)
                    found.append(rule)
                    if first_only:
                        break
            else:
                # Match Aho-Corasick semantics: order by where each pattern
                # ends in the payload, not by list order.
                hits = []
                for idx, rule in enumerate(self.rules):
                    pattern = self._folded_patterns[idx]
                    if not pattern or dst_port not in rule["ports"]:
                        continue
                    pos = payload_folded.find(pattern)
                    if pos == -1:
                        continue
                    hits.append((pos + len(pattern) - 1, -len(pattern), idx, rule))
                # Two patterns ending at the same byte (one a suffix of the
                # other, e.g. "7ujmko0vizxv" and "vizxv"): the automaton
                # reports the longer first, so the fallback must too or the
                # two disagree on which rule a packet is logged under.
                hits.sort(key=lambda h: h[:3])
                found = [rule for *_, rule in hits]
                if first_only:
                    found = found[:1]

            return found, time.time() - detection_start

        except Exception as e:
            if self._on_error is not None:
                self._on_error(f"Error during pattern matching: {e}")
            return [], time.time() - detection_start
