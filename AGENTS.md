# AGENTS.md — working agreement for `IPS`

This repo is the signature-based intrusion prevention sensor in a three-repo SOC platform. The SIEM lives in
`DaaneshB/SIEM`; the full process is `PROJECT_LOOP.md` there.

## Working loop (human in the loop)

- DB gives jobs. Jobs marked **RELEVANT** go through the full loop: plan →
  Agent 1 builds on a branch → Agent 2 reviews → Agent 3 reviews and tests in
  a scratch copy → fix, max 3 rounds.
- Ask clarifying questions before starting. Record answers in §Decisions.
- **Never credit the assistant anywhere.** No authorship trailers, no
  tool-generation footers, no assistant as git author or committer, no prose
  attributing the work to an AI. Commits use DB's identity. Exact patterns:
  `PROJECT_LOOP.md` §5 in the SIEM repo.
- **Ask DB for every commit message.** DB decides merges.
- Run the SIEM repo's guard before every push, in quick mode:
  `python ../SIEM/scripts/preflight.py --repo . --quick --email <yours> --name <yours>`.
  Quick mode deliberately: a full run would execute *this* repo's pytest
  without the kill switch set, which contradicts hard rule 1 below.

## Hard rules for this repo

1. **This sensor must never require the SIEM.** It runs with `soc_core`
   uninstalled and nothing listening on the ingest socket. `IPS_SIEM_EMIT=0`
   disables the hook entirely. There are tests asserting this; they are not
   optional.
2. **`Configurations/rules.json` is generated.** It is compiled from
   `rules/*.yml` in the SIEM repo via `soc-sigma compile`. Edit the Sigma
   rule and recompile; never hand-edit the generated file.
3. **The dashboard is read-only** and binds `127.0.0.1` only.
4. The packet path is the performance claim. `PatternMatcher` builds one
   Aho-Corasick automaton; anything added to `_process_packet` is on the hot
   path and needs a measurement, not an opinion.
5. `threshold_tracker.should_block()` advances a sliding window — call it once
   per detection and reuse the result.
6. **`ipsd/` (Rust) is held to the Python sensor, not the other way round.**
   A change to extraction, decoding, matching or `IPS_*` parsing lands in
   both, and `tests/test_rust_parity.py` (needs `cargo build --release` in
   `ipsd/`) must pass. After `rules.json` changes, regenerate
   `ipsd/tests/vectors.json` with `python -m tools.export_matcher_vectors`.
   What happens after the decision to block is not covered by this rule:
   the nftables backend, the retry of a failed block and the health line are
   ipsd's alone. So is following connections (`flows.rs`, `inspect.rs`), which
   may only add to what the search of single packets finds, never skip it.

## Safe data

Test fixtures only: the bundled traffic simulator, and RFC 5737 documentation
addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Never a
real capture or real credentials.

## Commands

```bash
IPS_SIEM_EMIT=0 pytest                      # the Python suite (parity tests skip without ipsd)
(cd ipsd && cargo test --release && cargo build --release)
python -m tools.export_matcher_vectors --check
```

---

## Decisions

| Date | Decision | Who |
|---|---|---|
| 2026-12-09 | Adopt the Project Loop | DB |

## Progress log

### 2026-12-09
- Process adopted. No code changes yet; improvements are task T2/T3.
