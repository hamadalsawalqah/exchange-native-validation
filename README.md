# Exchange — Stage 69 GitHub Actions native historical validation

## Purpose and scope

This package moves the unexecuted Stage 69 native historical NetBox experiment onto an ephemeral GitHub-hosted Ubuntu Linux runner. It reuses the earlier native API harness; no changes to frozen Stage 67 predictions or Stage 68 audit results are made. It attempts actual NetBox v4.2.0 versus v4.2.2 API behavior: authenticated assignment, restricted and anonymous denials, readback persistence, and fixture cleanup.

This is one historical application behavior case, not a newly discovered bug, general authorization proof, synthesis algorithm, or flagship result. The 53 other Stage 67 candidates remain unresolved.

## Run from GitHub

1. Create a **new, empty repository** at https://github.com/new (no README, .gitignore or license pre-added). This package contains no real application secrets or user data. A public repository can use GitHub-hosted standard Actions without metered minutes; a private repository may draw from included minutes and storage, or incur charges beyond your account's allowance.
2. On Windows, extract the ZIP and execute `PUBLISH_TO_GITHUB_WINDOWS.ps1`; it will ask for your new repository's HTTPS URL and upload these files with your usual Git authentication. Alternatively, commit this folder's contents via your preferred Git client, preserving `.github/workflows/exchange-stage69-netbox.yml`.
3. Open the repository's **Actions** tab. If prompted, enable Actions for the repository. Select **Exchange Stage 69 - NetBox native validation** > **Run workflow**. This is a manually triggered workflow; it does not run on every push.
4. Open the finished run. Download **exchange-stage69-native-evidence** from Artifacts, even if the job failed. Return the archive and relevant log excerpt for interpretation.

The workflow uses `ubuntu-24.04` and has a 90-minute job timeout, with cleanup within its shell runner. It does not create your own VM, require local Docker, or install a cloud environment. NetBox instances are isolated on 127.0.0.1 and use random test-only credentials; persistent test project volumes are removed. GitHub disposes of the ephemeral runner after the job.

## Explicit holds

- GitHub Actions may be unavailable or disabled on your account/repository.
- Some historical `netboxcommunity/netbox:v4.2.*-3.1.0` images might no longer be available. Both tags are checked **before** launching the test; a missing image is a HOLD, not a software-engineering result. Do not silently substitute a newer application version.
- Docker Hub registry rate limits, GitHub runner disk limits, or dependency/initialization failures can stop the job before reaching the API tests.
- The harness reproduces a historically documented bug and includes a limited set of authority controls. It cannot alone support general correctness or a novel exchange-compilation contribution.

## Expected evidence

- `RUNNER_ENVIRONMENT.txt`: environment and disk summary.
- `STAGE69_REMOTE_LOG.txt`: execution status and any HOLD.
- `STAGE69_NATIVE_420.json` and `STAGE69_NATIVE_422.json`, if application tests reach both versions.
- `STAGE69_NATIVE_CONTRAST.json`, only after both versions complete and the comparison executes.

A successful GitHub job is not by itself scientific success. The native contrast JSON and the endpoint assertions determine the evidence status.

## Software inputs

The runner clones historical `netbox-community/netbox-docker` tag `3.1.0`, validates the git tag, and requests exact historical image tags `v4.2.0-3.1.0` and `v4.2.2-3.1.0`. The application and Docker image versions are checked at runtime; no image or source-code bytes are included in this package. This run may pull third-party open-source packages from the internet. Tests may need further technical corrections if the deployed image differs from the assumptions encoded in the harness; any such change should be versioned and disclosed before interpreting comparative results.
