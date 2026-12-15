# Exchange Stage 75 — External application challenge qualification

**Status:** source-only challenge-selection package, not completed external execution or flagship validation.

Stage 74 reproduced 312/312 for the Exchange bridge and for a fully informed optimized proxy (272 RPCs each). No algorithmic superiority exists in that evidence. Stage 75 changes the *source of problems*, not the solution.

Two independent, preselected application repositories are used: **pretix** (event ticketing/order operations) and **InvenTree** (inventory and stock operations). Their `master` branches are retrieved once on a GitHub-hosted runner and the exact resolved commit SHA and source fingerprint are recorded. A branch is mutable; the run's full SHA, not the branch name, must be used for any subsequent independent reproduction. The repository choices and deterministic candidate selection rules are fixed in `PREDECLARED_CORPUS.json` before retrieval. The selection is not statistically representative.

The compiler precursor statically qualifies function-level *signals* for authority, mutation, and consumer/projection behavior using Python AST. It freezes at most three candidate functions in each of the three signal classes per repository, sorted by an immutable hash of source identity and path. Empty strata are reported, never silently filled. These are **not proven source-to-consumer obligations**; no API is executed and no adapter is synthesized here.

The next research step after acquisition is to inspect these fixed candidates for genuine application-level stateful behavior and externally declared permission rules, then construct an adapter only where there is sufficient real evidence. Require native multi-actor tests, revocation/authorization, write effect persistence, and a fully informed optimized conventional proxy/lens with exactly the same permitted information and budget.

## Execute

Use `PUBLISH_STAGE75_WINDOWS.ps1` to publish the package to the existing GitHub repository without `gh`; select **Exchange Stage 75 - External Source Qualification** on `main`, then download `exchange-stage75-external-source-evidence`. No Docker or Windows Linux environment required. GitHub workflow has a 20-minute cap and records diagnostic holds instead of substituting different repositories.

Local selftests: `python -m unittest discover -s tests -v` (three tests; no network required).
