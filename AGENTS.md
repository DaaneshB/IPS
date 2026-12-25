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
  `python ../scripts/preflight.py --repo . --quick --email <yours> --name <yours>`.

## Hard rules for this repo

1. **This sensor must never require the SIEM.** It runs with `soc_core`
   uninstalled and nothing listening on the ingest socket. `IPS_SIEM_EMIT=0`
   sends nothing at all. The tests in `ipsd/src/siem.rs` assert this; they are
   not optional.
2. **`Configurations/rules.json` is generated.** It is compiled from
   `rules/*.yml` in the SIEM repo via `soc-sigma compile`. Edit the Sigma
   rule and recompile; never hand-edit the generated file.
3. **`ips_events.log` and the messages to the SIEM are a contract.** The SIEM's
   `soc_core/mappers/` parses them, down to phrases in the messages. Change
   both repositories together, the reader first.
4. The packet path is the performance claim. Anything added between `parse`
   and `Sensor` (`ipsd/src/`) runs for every packet and needs a measurement,
   not an opinion.
5. **Following connections may only add** to what the search of single packets
   finds, never skip it. Whatever a sender does to a connection, an attack
   that is whole in one packet is found.
6. The threshold advances with every call: once per detection, and reuse the
   answer.

Use the words of `GLOSSARY.md`. Decisions that are hard to reverse are in
`docs/adr/`.

## Safe data

Test fixtures only: captures written by `tools/make_*_pcap.py`, and RFC 5737
documentation addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Never a
real capture or real credentials.

## Commands

```bash
(cd ipsd && cargo fmt --check && cargo clippy --all-targets --release -- -D warnings)
(cd ipsd && cargo test --release && cargo build --release)
pytest                                # the tools; live tests need root and Linux
python -m tools.make_demo_pcap        # after rules.json changes, and:
ips-eval baseline                     # needs this checkout inside SIEM/
```

---

## Decisions

| Date | Decision | Who |
|---|---|---|
| 2026-12-09 | Adopt the Project Loop | DB |
| 2026-12-24 | `ipsd` is the only sensor; the Python one is removed (`docs/adr/0001`) | DB |

## Progress log

### 2026-12-09
- Process adopted. No code changes yet; improvements are task T2/T3.
