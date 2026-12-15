# Exchange Stage 73 — real-source consumer obligation prototype

This is a **bounded research prototype**, not a general-purpose correct migration compiler.

## Provenance

- `Starlette 0.50.0` open-source framework, from the installed package; `source_facts()` hashes real installed source, parses AST and extracts **three actual callsites**: `Request.cookies` calls `Headers.getlist('cookie')`, and `SessionMiddleware` calls `MutableHeaders.append('Set-Cookie', ...)` from two branches.
- The operation semantics are qualified by replay against **real** `starlette.datastructures.MutableHeaders` and independently against `multidict.CIMultiDict 6.7.1`.
- The investigator-defined change is from raw ordered header pairs to a JSON field map, with an optional duplicate-preserving representation or full ordered representation. **Not an observed historical software migration.**
- Source parser recognizes a **narrow, known AST pattern**. It does not extract arbitrary consumer behavior, authorization code, or business semantics.

## Files

- `stage73.py`: source-site extraction, candidate search, counterexample generation, bounded native replay, and generator.
- `adapter_runtime.py`: independent transport semantics; is embedded in standalone generated adapters.
- `asgi_native.py`: native in-process Starlette HTTP experiment with two requests and session persistence. It imports and executes the generated adapter's trusted-internal encoding path.
- `tests`: native falsification, authorization-projection and refutation tests.
- `outputs/*.json`: source provenance, observed results, counterexamples and native ASGI comparison.
- `generated/*_adapter.py`: executable adapters.

## Run

On Linux / macOS with the pinned packages from `requirements.txt`:

```bash
python -m unittest discover -s tests -v
python stage73.py
python asgi_native.py
```

On Windows, execute `RUN_STAGE73_WINDOWS.ps1` with standard PowerShell (creates a local virtual environment); `-UseExistingEnvironment` skips installation when all pinned dependencies are already present.

The provided `.github/workflows/exchange-stage73.yml` runs the same test on an Ubuntu GitHub runner if copied into a repository under `.github/workflows/` with package files under `stage73/`.

## Scientific bounds

The real-source ASGI demo uses an investigator-created route and boundary around the open-source Starlette application; it is not an untouched independent native consumer project. The permission lists in the bounded tests are explicitly **externally supplied**, not inferred from Starlette. ASGI cookies travel within a trusted, internal channel, not a public or restricted-principal exchange.

No full-system correctness proof, unseen independent version validation, or superiority over existing edit-lens / multidict / I/O migration implementations is claimed. See `RESEARCH_NOTE.md`.
