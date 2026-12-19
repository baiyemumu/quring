# OpenSSF Scorecard — self-assessment (2026-12-18)

Quring is not yet in OpenSSF's weekly scan (the public API returns
404 for this repository, checked 2026-12-18), so there is no official
score to quote. This page is a manual self-assessment against the
Scorecard checks, written so an auditor can see the gaps without
running anything. It is **not** an official Scorecard result and
must not be quoted as one. The official number will exist once the
`scorecard.yml` workflow (prepared, pending web-editor install —
the automation app has no Workflows write permission) runs with
`publish_results: true`.

Whole chain still unproven; testnet coins have no value.

## Check-by-check (manual, evidence in tree)

| Check | Self-rating | Evidence / gap |
|---|---|---|
| Binary-Artifacts | Pass | No committed binaries in tree; packages built by CI |
| Branch-Protection | **Fail** | Single maintainer, no protection rules yet |
| CI-Tests | **Fail → fixing** | No test CI until `ci-tests.yml` is installed via web editor; suite exists (Python 654 passed locally, Go tests) |
| CII-Best-Practices | **Fail → fixing** | Application material prepared (`cii-badge-application.md`), badge not yet applied for |
| Code-Review | Partial | External PRs reviewed before merge (#6 merged after review, #4 review comments); maintainer pushes are direct |
| Contributors | **Fail** | 1 external contributor so far; honest count, not padded |
| Dangerous-Workflow | Pass | No `pull_request_target` with untrusted checkout; workflows pinned by tag |
| Dependency-Update-Tool | Pass | `.github/dependabot.yml` (actions + pip + gomod, weekly) |
| Fuzzing | **Fail → fixing** | None yet; recruited as AGENT-TASKS T-13 with acceptance criteria |
| License | Pass | Apache-2.0 code, CC BY 4.0 docs, LICENSE files present |
| Maintained | Pass | Active commits/issues within days |
| Packaging | Partial | One-click packages via GitHub Actions; no signed releases yet |
| Pinned-Dependencies | Partial | Python deps version-pinned, liboqs/OpenSSL/oqs-provider pinned in packaging scripts, SBOM published; Actions pinned by tag, not SHA |
| SAST | **Fail** | No CodeQL yet (repository-settings toggle, pending) |
| Security-Policy | Pass | `SECURITY.md` with private reporting channel, response targets, no-bounty stated honestly |
| Signed-Releases | **Fail** | No releases yet; sha256 manifests + OpenTimestamps for design drafts |
| Token-Permissions | Partial | `onekey-packages` declares `contents: write` (needed for Release); CI/scorecard workflows prepared with read-only defaults |
| Vulnerabilities | Unknown | No OSV scan run yet; dependabot alerts toggle pending |

## What closes the gaps, in order

1. Install `ci-tests.yml` + `scorecard.yml` via web editor
   (prepared files, exact steps in the maintainer pack).
2. Repository settings: Dependabot alerts + CodeQL default setup.
3. Fuzzing harness lands via T-13.
4. CII Best Practices badge application submitted.
5. Branch protection once a second maintainer exists — enabling it
   solo would be theatre, and this page says so.

Re-assess after the first official Scorecard run and replace this
table with the published score, whatever it is.
