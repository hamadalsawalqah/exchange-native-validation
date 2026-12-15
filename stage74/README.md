# Exchange Stage 74 — Authority-Boundary Falsification

**Status: LOCAL NATIVE PASS; NO FLAGSHIP ALGORITHMIC ADVANTAGE.**

Purpose: Determine when a lossy client-side exchange view cannot preserve a future, *authorized* state-changing operation, and whether source-side mediation does better than a fully informed ordinary RPC proxy.

## Inputs and custody

- Independently reproduced Stage 73 GitHub archive: `exchange-stage73-real-source-evidence.zip`; byte-identical local independent rerun of four Stage 73 JSON reports; Stage 73 generated adapter tied with an ordinary grouped multimap on the tested Starlette case.
- `native_app.py`: a **new investigator-built FastAPI** service used only for Stage 74. Not a naturally occurring failure or previously unseen software change.
- Source-dependency scanner: direct `self.field` AST references in three service methods. Its policy is **supplied by the investigator**, not inferred from FastAPI or the application.
- No passwords, production credentials, cloud resources, model calls, or native application installation are required. Python packages are pinned in `requirements.txt`.

## Five arms, identical authorized workloads

- `local_projection`: only public `reserved` and `label`, but no access to private `quota`; deliberately simple offline baseline.
- `full_replica`: all fields locally, including private quota. Numerically faithful but violates the declared export restriction for both member and guest.
- `source_proxy`: independent fully remote native FastAPI calls for all operations.
- `optimized_proxy`: independent hand-optimized fully informed proxy; caches stable public status and forwards only state-changing authorized operations.
- `generated`: stage74 compiler selects a LOCAL, SOURCE_RPC, or DENY handling mode from limited native source AST fields plus supplied policy; executes `generated/exchange74_bridge.py`.

The optimized proxy is independently coded and does **not** call the generated adapter. It is a **very strong baseline for this domain**.

## Measurements (local execution)

312 native FastAPI traces: initial hidden quota 0..3; roles member/guest; sequences length 1..3 over status, reserve-one, reserve-two. There are 816 total observations. Source reference and candidate arms reset to the same initial state per trace.

| Arm | Exact trace matches | Native RPC calls | Client-side quota export (per trace) |
|---|---:|---:|---:|
| local projection | 215/312 | 0 | 0 |
| full replica | 312/312 | 0 | 312/312 (policy violation) |
| ordinary source proxy | 312/312 | 816 | 0 |
| hand-optimized proxy | 312/312 | 272 | 0 |
| generated bridge | 312/312 | 272 | 0 |

`HOLD`: the generated bridge cannot claim superiority; it **ties the optimized proxy**. The 272 vs 816 calls advantage is not distinctive because caching/operation-aware forwarding is standard practice.

## Falsifying witnesses

**Offline impossibility**: Two source states with hidden quotas 0 and 1 produce the same public projection (`reserved=0`, `label=open`). The same authorized `reserve(1)` operation produces `ok=false` and `ok=true` respectively. A deterministic offline adapter receiving only the common projection and operation must return the same result for both, contradicting the native source. This is a basic indistinguishability argument, not a newly invented theorem.

**No coherence, no preservation**: After a separate actor changes `reserved` from 0 to 7, the bridge's cached local status returns 0, whereas the source returns 7. Strong preservation across concurrent source updates needs an explicit freshness/invalidation contract or a remote read. No general correctness guarantee is claimed.

**Side-channel limitation**: An authorized `reserve(1)` success bit can reveal information about the hidden quota. The experiment establishes only that the raw quota field was not exported by the mediated arms, **not noninterference or privacy**.

## Reproduce

On a machine with Python 3.12+: install pinned requirements from `requirements.txt`, then run:

```bash
python -m unittest discover -s tests -v
python stage74.py
```

Or publish to the existing GitHub repository with `PUBLISH_STAGE74_WINDOWS.ps1` and manually trigger `Exchange Stage 74 - Authority Boundary Stress Test` in Actions; download the `exchange-stage74-native-evidence` artifact. GitHub Actions workflow uses Linux and installs pinned dependencies.

## Scientific conclusion

Stage 74 excludes two weak novelty stories: ordinary finite-state minimization and uncomplicated remote mediation. Both are well-known in broader literatures. The only defensible flagship direction is to discover **previously unexpressed consumer obligations and native authority boundaries automatically**, synthesize correct interactions under concurrency/revocation, and beat **fully informed** optimized baselines on unselected external applications. Stage 74 does **not** demonstrate those capabilities.
