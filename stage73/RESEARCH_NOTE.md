# Stage 73 — scientific interpretation and hostile assessment

## Objective

**Testable question:** Can a bounded compiler infer from authentic consumer call-sites that a destructive single-value representation is insufficient for future operations, then emit an executable alternative which preserves native multi-step behavior?

## What is actually source-derived

Three AST call-sites in Starlette v0.50.0 (`Request.cookies` and `SessionMiddleware`) imply operations of classes `getlist` and `append`. The method definitions are also found in authentic `datastructures.py`. The compiler uses these operation types to select among three known candidate representations by bounded differential replay. It does **not** discover those method semantics by sound static interpretation: it qualifies them experimentally. The operated-on keys in the bounded model are normalized generic keys; the authentic HTTP validation uses `Cookie` / `Set-Cookie` call-sites and a generated trusted-internal adapter.

## Native causal contrast

An investigator-defined ASGI transport boundary converts raw HTTP header pairs to JSON and back before native Starlette processes them and after it emits them. A native `Request.cookies` consumer receives two Cookie fields; a native session middleware appends a Set-Cookie after the response's own Set-Cookie. For each adapter, execute a request and a subsequent state-dependent request. This is an **in-process application experiment** with a research route, not a previously unseen real-world production failure. Source-site selection was informed by the known library semantics, so it is not an unbiased benchmark.

Single-value map must fail; duplicate-preserving map and ordered pair representation should pass. A conventional ordered multimap is a very strong baseline in this domain and already preserves this behavior. The experiment **does not establish an advantage over that baseline**.

## Falsification and bounded proof limits

- Exhaustively check up to 3 raw records, 2 key names, 2 values and operation sequences of length 1 or 2 over a fixed grammar. Counterexample is an exact input sequence, not a general theorem.
- Test seeded longer unseen traces against two native libraries, Starlette and `multidict`. These are third-party libraries but only **one source-extracted case family**.
- Unknown API operations, unknown semantic maps, impossible forced lossy representations and incomplete write policies return HOLD, not a fabricated adaptation.
- Authorization lists are investigator supplied. Tests assert that hidden raw `Authorization` values do not appear in projected output and that forbidden named operations do not change state. This is **not an information-flow or native authorization guarantee**.
- Results depend on precise package versions, installed source hashes and the bounded alphabet. This does not imply correctness for arbitrary byte casing, custom header semantics, arbitrary ASGI continuation, external identity resolution or production deployments.

## Relevant published work to compare next

1. Li et al., *A Sound Static Analysis Approach to I/O API Migration*, OOPSLA 2025, DOI 10.1145/3763071. A much more general source analysis/synthesis line.
2. APIFix, program-synthesis approach to API adaptation (OOPSLA 2021).
3. Cambria edit lenses (2021).
4. Lenses for Partially-Specified States (ESOP 2026).
5. Built-in multi-dict representations from Starlette and `multidict`; a **fully informed strong baseline that handles this instance**.

## Interpretation and next substantive criterion

This stage is a credible **native consumer-to-transport proof of feasibility**, not the flagship. A strong paper needs a new mechanism that exceeds conventional multi-dict / edit-lens / API migration capacities, case selection independent of known failures, source-derived native authority, proper negative cases, and untouched independent validation across multiple real application changes. If strong baselines tie, report the tie.
