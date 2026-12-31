# FutureDevGuys Org Automation

This repository is the shared automation home for `FutureDevGuys`.

## Renovate

The shared preset is `renovate-config.json`; `.github/renovate-config.js` contains runtime configuration only. Active repositories opt in with the minimal dependency-automation marker below. They inherit the shared defaults without needing a local Renovate configuration. Repositories can add ordinary `renovate.json` package rules for their own approval requirements, disabled managers, or native post-upgrade tasks.

The default pipeline runs Renovate every six hours, then immediately runs the central merge sweep. The sweep also runs hourly for recovery. Renovate creates signed commits and labels candidates; the separate merge owner verifies repository and author identity, current base/head, all observed check/status results, GitHub mergeability, and merge postconditions. It can refresh a trusted branch and re-evaluate it in the same run. Conflicts or unsigned branches blocked by repository protection request native Renovate reconstruction, with at most one targeted recovery run in a dispatch chain. Signature enforcement follows each repository's protection; a native GitHub rebase that loses a signature does not introduce a new global hold on repositories without that requirement.

Minor, patch, pin, digest, lockfile-maintenance and rollback updates are automatically eligible after the configured release-age and check requirements. Major upgrades and replacements are created with a persistent `manual-review` label and require one current-head maintainer approval before the checked merge path. The Dependency Dashboard remains available for visibility and rebase requests; creation approval is not used as proof of merge approval. There is no central list of workload paths or repository-specific exceptions. Each repository owns any additional approval policy.

For existing manually held PRs, an approved review from a maintainer must target the current head. A maintainer who is also the PR author can instead add a label named `merge:<full-head-SHA>`, for example `merge:0123456789abcdef0123456789abcdef01234567`. The sweep verifies the labeling actor's write access and the exact current head. `do-not-merge`, failing contracts, failing/pending checks, and GitHub branch protection remain effective. A newer commit invalidates an earlier head-specific approval.

The sweep refreshes or requests a signed rebuild of a trusted manually held PR before waiting for approval, so the reviewer receives a current merge candidate. Repositories that need extra approval must configure `addLabels: ["manual-review"]` in the relevant package rule. That merge-time rule protects both existing and future PRs. Native dashboard approval only controls PR creation and must not be confused with merge authorization. Renovate preserves labels edited by another account, so an initial migration may also require reconciling old missing classification labels once.

### Running Renovate outside FutureDevGuys

#### Automatic PRs without a stored token

For an external GitHub.com repository, save the following as `.github/workflows/dependencies.yml` on the default branch. Enable Issues for the dashboard and **Settings → Actions → General → Allow GitHub Actions to create and approve pull requests** if allowed by your organization. This setting applies to the repository. The shared job only proposes updates. No local Renovate config, inherited secrets or bot account is needed.

```yaml
name: Dependency updates
on:
  workflow_dispatch:
  schedule:
    - cron: '23 6 * * 1'
permissions:
  contents: write
  issues: write
  pull-requests: write
  statuses: write
  checks: read
jobs:
  renovate:
    uses: FutureDevGuys/.github/.github/workflows/renovate-repository-pr.yml@main
```

Use `@main` only if you trust future changes to this repository with those write permissions. For review before upgrades, replace `main` with a reviewed full commit SHA and maintain that pin yourself. Each call uses the policy and image pin from the same revision. Keep one writer per repository. FutureDevGuys repositories use the [organization marker](#dependency-automation-marker) instead.

Choose **Actions → Dependency updates → Run workflow** on the default branch to check now. Look for the dependency count, lookup warnings and number of new PRs in the job log. The weekly example limits runner time. Use a daily schedule for larger backlogs because the shared default limits creation to three PRs per hour. The job reads checks and publishes release-age statuses. [GitHub charges the caller](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#how-reusable-workflows-use-runners) when applicable. Only schedule and manual dispatch on the default branch run this job.

The temporary token cannot update `.github/workflows/`, so the runner excludes those files by default. [GitHub requires approval for resulting PR workflow runs](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow#triggering-a-workflow-from-a-workflow). Use the bot option below for unattended CI or workflow edits. Keep checks and merge decisions in the caller. The shared labels alone never merge a PR.

#### Read-only preview or dedicated bot

On GitHub.com, call [Renovate one repository](.github/workflows/renovate-repository.yml) from the repository you want to update. Replace `FULL_COMMIT_SHA` with a reviewed 40-character commit of this repository. That revision supplies the runner, image digest and shared preset. FutureDevGuys repositories continue to use the organization marker.

```yaml
name: Preview dependency updates
on:
  workflow_dispatch:
permissions:
  contents: read
  issues: read
  pull-requests: read
jobs:
  renovate:
    uses: FutureDevGuys/.github/.github/workflows/renovate-repository.yml@FULL_COMMIT_SHA
```

The default preview uses the caller's read-only GitHub token and reports aggregate counts. For PRs with a dedicated bot, add `with: {dry-run: false}` and map `secrets: {RENOVATE_TOKEN: "${{ secrets.RENOVATE_TOKEN }}"}` on the calling job. Use [a bot credential scoped to that repository](https://docs.renovatebot.com/modules/platform/github/) with workflow access if updating Actions. Use trusted triggers on the default branch and only one writer per repository. Never pass inherited secrets.

The caller controls scheduling. There is no organization inventory scan, shared cache, signing key, post-upgrade hook allowance or merge sweep. The labels in the preset still apply. Test locally with Python 3 and Mike Farah's yq v4 using `python3 -m unittest discover -s .github/tests`.

#### Optional checked merges for external repositories

Use [the caller-only merger](.github/workflows/automerge-repository.yml) alongside the temporary-token writer when you want routine updates merged after CI. The writer alone never merges. This option trusts the calling repository's write-capable workflows, which share the GitHub Actions bot identity. A verified bot signature does not uniquely identify the workflow. Restrict write access to trusted workflows and require up-to-date branches with required status checks. Merge jobs run one at a time per repository, but the GitHub merge API binds only the head SHA. Strict branch protection covers concurrent writes outside this job. The built-in token still needs a maintainer to start PR checks after each update.

For unattended PR checks, install the hosted Renovate App and extend `github>FutureDevGuys/.github:renovate-config` in your Renovate config. Use it as your only writer. A separately operated GitHub App writer using [the same preset](renovate-config.json) also works if it meets the identity requirements. The shared writer does not mint App installation tokens. Set `trusted-bot-id` under `with` to the numeric **bot user ID** as a quoted string. Verify it independently using the trusted app's account with `gh api 'users/APP-SLUG[bot]' --jq .id`. The app must make GitHub-signed commits with its bot identity and apply the preset labels. The merger still uses only the caller's temporary token. A human account or PAT writer is ineligible.

Save this separate example in `.github/workflows/merge-dependencies.yml`. Set `Check` to the name of your pull request workflow and `verify` to the exact successful check name it produces. Use a reviewed full SHA instead of `main` to pin the implementation. Set `dry-run: true` under `with` for an initial evaluation. Remove it to enable writes.

```yaml
name: Merge dependency updates
on:
  workflow_dispatch:
  schedule:
    - cron: '13 6 * * 1'
  workflow_run:
    workflows: [Check]
    types: [completed]
permissions: {}
jobs:
  merge:
    permissions:
      contents: write
      issues: write
      pull-requests: write
      checks: read
      statuses: read
    uses: FutureDevGuys/.github/.github/workflows/automerge-repository.yml@main
    with:
      required-check: verify
```

A successful CI event evaluates only its own head. Manual dispatch or a schedule on the default branch evaluates open proposals and can merge at most one per run. The weekly retry catches late checks, later approvals and superseded pending jobs. Each merge makes other branches stale. For active projects run both writer and retry daily to avoid waiting a week for each rebase. Schedule it ahead of your writer so rebase requests can be picked up on the next pass. The job checks out only shared code. It never runs the proposed code, downloads PR artifacts or inherits secrets. The PR must be a same-repository `renovate/` branch with one verified commit from the selected bot and bot-applied `renovate` and `automerge-candidate` labels. Workflow edits require separate handling. Changes under `.github/` and past or current review holds need a maintainer approval on the current head. Removing a review label does not authorize a merge. Explicit holds still win.

Approve pending CI runs in GitHub when necessary. Once CI passes, check the merge job's aggregate reasons. For `approval_required`, review that exact revision and run **Merge dependency updates** manually after approval. A stale branch gets a `rebase` request for the next Renovate pass. Recheck the new head. All observed checks and statuses must succeed, including unrelated jobs. Skipped, neutral, pending or failed jobs block merging. The named check must appear exactly once. Avoid duplicate push and PR checks on the same branch and approve the original CI run. The current limit is 100 check runs and 100 statuses per head. Enable squash merging in the caller. GitHub's native auto-merge setting is optional.

The job returns `merged-sha` only after verifying the squash commit and its parent. A merge using the temporary token ordinarily does not trigger push workflows. If your project needs a post-merge build, use a separate caller job that checks this output against the current default branch before dispatch. Keep project-specific build and release permissions out of the merger. If post-merge verification fails, check the merged PR and its squash parent before manually starting any missing build. A later sweep only sees open PRs.

### Latest Docker images

Use normal Compose syntax: `image: vendor/application:latest@sha256:<current-digest>`. Renovate's built-in Compose manager updates the digest while preserving `latest`. The shared preset enables digest pinning and applies no release-age delay to digest updates. A plain `latest` tag is initially pinned by Renovate; no executable comment or per-image central rule is needed. A Git-backed deployment owner can deploy the merged change through its normal webhook.

### Version annotations

The shared regex manager supports `# renovate: datasource=github-releases depName=owner/repo` followed by a YAML field such as `my_tool_version: "v1.2.3"`. Field names end in `_version` or `_VERSION`; this is for versions not already understood by a native manager. It does not turn arbitrary Compose comments into policy directives.

### Optional repository-owned hooks

Native `postUpgradeTasks` are opt-in. The shared runtime permits only a fixed Python command form that verifies a repo-owned script's SHA-256 before execution, clears its inherited environment, and supplies one literal argument. The approved relative path, hash, argument, and output `fileFilters` live in that repository's `renovate.json`, and must be updated alongside its script. The command-pattern contract is tested in `.github/tests/test_dependency_pipeline.py`. This is a source-integrity and credential-environment boundary, not a sandbox for untrusted repository owners. Do not enable arbitrary shell commands in the shared runner.

### Privacy and API limits

Detailed logs and private merge evidence are encrypted before upload; only aggregate outcome counts are published in plaintext. The complete Renovate lookup/HTTP/repository cache is also encrypted and restored between runs. Encryption uses the existing automation credential through GnuPG's standard-input interface, so credential rotation intentionally invalidates older cache/diagnostic artifacts. Administrators with custody of that credential can decrypt retained artifacts with `.github/scripts/private_artifacts.py`; never paste the credential into arguments or logs.

The runtime passes both the platform token and `GITHUB_COM_TOKEN`, with an explicit authenticated GitHub host rule. A dedicated `GITHUB_COM_TOKEN` secret is used when present, otherwise the existing platform token is reused. This avoids anonymous GitHub API limits during preset/changelog/tool lookup. The low per-repository PR creation rate and complete persistent cache reduce repeat work. Open review-held PRs do not consume a concurrent-PR or branch cap, so they cannot starve routine updates; the API-budget guard and runtime timeout still bound each run. Only the two newest encrypted cache snapshots are retained, avoiding storage growth from four runs per day; private diagnostics expire separately after seven days. Network/server failures get one bounded retry; authentication/configuration failures and exhausted API budgets do not trigger a futile retry loop. Scheduled runs provide recovery after provider outages or quota resets.

### How the central runner saves work

The organization marker stays manual. Each scheduled scan checks the full inventory, including unchanged repositories, because a new upstream release can appear without a local commit. A transient retry skips repositories with an explicit successful completion and no reported error. Missing completion evidence keeps a repository in the retry. Ambiguous or global errors retain the full retry set. The original one-retry cap, rate guards and merge follow-up still apply.

The merge sweep can defer commit and file pagination for a clean, current branch waiting on a human. It still prepares stale or blocked branches, verifies exact-head approval and reloads the evidence before a merge. Never disable required checks to save minutes. A private caller or downstream private PR job can still consume the owner's included compute.

Automatic recovery passes only the originating run ID. The next job downloads the encrypted evidence, extracts the nonempty target list privately and validates it against fresh marker discovery. If the evidence is unavailable, invalid or stale, let the next scheduled scan recover. Never type private repository names in dispatch inputs. For a manual test, choose `dryRun: full` and a public adopter or leave the selection blank. Leave both recovery fields at their defaults.

The cache is compressed once, encrypted, uploaded without extra compression and restored in one pass into a private staging directory. Use an empty or absent destination for restore. Encryption protects stored artifacts. The runner processes plaintext while executing, so keep sensitive inputs and diagnostics out of public workflow logs.

## Required Actions secrets

- `RENOVATE_TOKEN` for the configured automation principal
- `RENOVATE_GIT_PRIVATE_KEY`, a dedicated signing-only private key whose public key is registered with that principal
- `SECURITY_AUDIT_TOKEN` with read access to every private repository declared
  in `.github/security-scan-adopters.json`
- `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` when private Docker Hub access is needed
- `GHCR_USERNAME` and `GHCR_TOKEN` when private GHCR access is needed

WHEN configuring the manual security adoption audit THEN you SHALL provide
`SECURITY_AUDIT_TOKEN`; the repository-scoped workflow token cannot enumerate
private sibling repositories. WHEN enabling the root skill-projection job THEN
you SHALL also expose that read token to `FutureDevGuys/personal-containers` so
Actions can check out the exact private submodule gitlinks.

An optional portable Docker runner can extend this preset at runtime. It should
default to explicit repositories, not broad token autodiscovery.

## Execution policy

Renovate runs every six hours at minute 17; the merge recovery sweep runs hourly at minute 37. Both support `workflow_dispatch` from this repository's `main`. These remain the only automatically triggered custom workflows. Security and owner-specific CI remain subject to their separately declared policy.

Both runners derive adopters from exact default-branch commits and the same minimal marker. Ambiguous identities, unreadable or partial inventory, and malformed present markers fail closed. The merge workflow derives its repository identities from that receipt; optional identity assertions follow immutable repository IDs through renames. The policy owner is included implicitly.

The historical signing identity can be supplied through the optional `RENOVATE_GIT_IGNORED_AUTHORS` Actions variable during migration so Renovate can rebuild its own old branches. It does not authorize overwriting unrelated human edits. The current Git author is derived from the authenticated GitHub principal's verified noreply identity.

## Dependency-automation marker

To participate, install this exact file as
`.github/workflows/dependency-automation.yml`, replacing `<SHA>` with one
40-character commit SHA from this repository:

```yaml
name: dependency-automation

on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  adopt:
    uses: FutureDevGuys/.github/.github/workflows/dependency-automation-marker.yml@<SHA>
    permissions:
      contents: read
```

The marker is manual-only and contains no runtime policy. The central parser
requires this byte shape and rejects a mutable ref, another trigger, widened
permissions, inputs, secrets, conditions, steps, or an additional job. Shared
behavior remains in this repository; normal scheduled runs do not invoke the
marker workflow.

Repository-specific CI opt-outs and cross-owner release approvals belong in local Renovate configuration; they are not shared defaults.
