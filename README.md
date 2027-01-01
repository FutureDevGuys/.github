# FutureDevGuys Org Automation

This repository is the shared automation home for `FutureDevGuys`.

## Renovate

**Start with [Mend hosted Renovate](#hosted-renovate-on-mend)** for personal and organization repositories. Install the App and extend one public preset. New projects can follow the same policy regardless of owner. Keep one writer per repository.

| Who runs the scan | When to choose it | Where the work runs |
| --- | --- | --- |
| [Mend](#hosted-renovate-on-mend) | Default for unattended proposals | Mend processes the source. Your repository runs CI and any optional merge job. |
| [Repository Actions](#automatic-prs-without-a-stored-token) | Keep scanning inside your own Actions account | GitHub bills the caller even when the reusable workflow is public. |
| [Central Actions](#dependency-automation-marker) | Existing organization workloads that need approved hooks or shared encrypted recovery | The public policy repository runs trusted scans across enrolled repositories. Read [the privacy boundary](#privacy-and-api-limits) first. |

### Shared update policy

Minor, patch, pin, digest, lockfile-maintenance and rollback updates are automatically eligible after the configured release-age and check requirements. By default, major upgrades and replacements are created with a persistent `manual-review` label and require one current-head maintainer approval before the checked merge path. The Dependency Dashboard remains available for visibility and rebase requests; creation approval is not used as proof of merge approval. There is no central list of workload paths or repository-specific exceptions. Each repository owns any additional approval policy.

For existing manually held PRs, an approved review from a maintainer must target the current head. A maintainer who is also the PR author can instead add a label named `merge:<full-head-SHA>`, for example `merge:0123456789abcdef0123456789abcdef01234567`. The sweep verifies the labeling actor's write access and the exact current head. `do-not-merge`, failing contracts, failing/pending checks, and GitHub branch protection remain effective. A newer commit invalidates an earlier head-specific approval.

The shared policy batches routine npm `devDependencies` and Composer `require-dev` patch updates by package manager across the repository. This keeps a shared dependency together across workspace manifests. Updates with extra labels such as `manual-review` get a separate package branch. Existing groups take precedence. Major, runtime and replacement updates stay outside these batches. Override grouping with a later package rule if needed.

The sweep refreshes or requests a signed rebuild of a trusted manually held PR before waiting for approval, so the reviewer receives a current merge candidate. Repositories that need extra approval must configure `addLabels: ["manual-review"]` in the relevant package rule. That merge-time rule protects both existing and future PRs. Native dashboard approval only controls PR creation and must not be confused with merge authorization. Renovate preserves labels edited by another account, so an initial migration may also require reconciling old missing classification labels once.

### Choosing a Renovate writer

Before switching an enrolled project to Mend, remove its [central marker](#dependency-automation-marker), verify the next inventory excludes it and wait for running scans to finish. The policy repository itself is always a central target.

#### Hosted Renovate on Mend

Install the [Renovate GitHub App](https://github.com/apps/renovate) only on the repositories Mend may read and update. Choose **Renovate Only** and **Scan and Alert** for interactive PRs. Disable other Renovate writers before onboarding. Finish or close their open proposals and remove obsolete bot branches after checking for unique work. Edit `renovate.json` in the onboarding PR to contain the following, then merge it. For an existing config, add the preset to `extends` and keep your project rules.

```json
{
  "extends": ["github>FutureDevGuys/.github:mend"]
}
```

If the onboarding PR suggests the generic organization preset, replace it with the hosted preset above. Check the first scan in the Mend dashboard, then verify the dashboard issue or a proposed update on GitHub. This is enough for proposals. [The hosted preset](mend.json) follows the [shared policy](renovate-config.json) on its default branch and lets Renovate rebase according to branch protection, conflicts and explicit requests. The shared hourly limit controls new PRs while held majors leave room for routine updates. Keep the default `renovate/` branch prefix, labels and disabled native automerge when using the [optional checked merger](#optional-checked-merges-for-external-repositories). Review local presets for conflicting automerge rules. No scanning workflow, personal token or shared runner secret is needed.

[Mend Community Cloud](https://docs.mend.io/renovate/latest/mend-renovate-cloud) runs the scan within its own scheduling and resource limits. [GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions) still applies to your CI, merge jobs and builds. Repositories that depend on self-hosted post-upgrade commands need a compatible writer.

#### Automatic PRs without a stored token

Save this file as `.github/workflows/dependencies.yml` on the default branch. Enable Issues for the dashboard and **Settings → Actions → General → Allow GitHub Actions to create and approve pull requests** if your organization allows it. No local Renovate config or custom bot is required.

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

The default only proposes updates. For checked merges in the same file, add the following under `uses` at the same indentation. Replace `verify` with the exact GitHub Actions check name. Run manually on the default branch first. Remove `dry-run: true` to enable writes for both jobs. See [merge requirements](#optional-checked-merges-for-external-repositories) before enabling this option.

```yaml
    with:
      required-check: verify
      dry-run: true
```

With a check configured, each scheduled or manual run considers existing PRs first. Renovate then picks up rebase requests and proposes new updates. A failed merge check leaves the run red but still allows the proposal scan. The job exposes `merged-sha` for a verified merge. You can also add a `workflow_run` trigger as in the merger example below to evaluate successful PR checks without starting another scan. Keep the schedule even with that trigger. Completion events can be missed after manual CI approval. Use a daily schedule for active projects and a weekly schedule for quieter ones.

Use `@main` only if you trust future changes to this repository with those write permissions. To review upgrades first, pin the workflow to a full commit SHA. The Actions writer loads the policy and image pin at that revision. [GitHub charges the caller](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#how-reusable-workflows-use-runners) when applicable.

[GitHub requires a maintainer to start PR checks](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow#triggering-a-workflow-from-a-workflow) for proposals from the built-in token. This writer excludes `.github/workflows/` because it cannot push workflow edits. Choose Mend for unattended PR checks or workflow update proposals.

#### Read-only preview or dedicated bot

On GitHub.com, call [Renovate one repository](.github/workflows/renovate-repository.yml) from the repository you want to update. Replace `FULL_COMMIT_SHA` with a reviewed 40-character commit of this repository. That revision supplies the runner, image digest and shared preset. An existing central marker must be removed before activating a second writer.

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

The caller controls scheduling. There is no organization inventory scan, shared cache, signing key, post-upgrade hook allowance or merge sweep. The labels in the preset still apply. Test locally with Python 3 and Mike Farah's yq v4 using `python3 -m unittest discover -s .github/tests`. With the Renovate CLI version pinned in [the runner](.github/workflows/renovate.yml) on PATH, run `python3 .github/tests/verify_renovate_preset.py` for a real lookup against npm and Packagist in a temporary directory.

#### Optional checked merges for external repositories

For Mend, save this example as `.github/workflows/merge-dependencies.yml`. It trusts the Renovate App's bot user ID, verified with `gh api 'users/renovate[bot]' --jq .id`. A different GitHub App needs its own independently verified bot user ID. Human accounts and PAT writers are ineligible. The merger uses the caller's temporary token and runs no dependency scan.

Set `Check` to your PR workflow name and `verify` to the exact successful check name it produces. Use a reviewed full SHA to pin the merger. Run manually on the default branch and check the results before removing `dry-run: true`. If you use the Actions writer, prefer the one-file option above. For an existing separate Actions merger omit `trusted-bot-id` to retain the Actions identity. Never enable two merge workflows.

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
      trusted-bot-id: '29139614' # renovate[bot]
      dry-run: true
```

Restrict write access to trusted workflows. The Actions bot identity is shared by workflows with write access. Merge jobs run one at a time per repository. Require up-to-date branches with required checks where available because GitHub's merge API binds only the PR head. Strict branch protection also covers concurrent changes by other writers.

A successful CI event evaluates only its own head. Manual dispatch or a schedule on the default branch evaluates open proposals and can merge at most one per run. The weekly retry catches late checks, later approvals and superseded pending jobs. Each merge makes other branches stale. For active projects schedule the retry daily. Mend controls its own scan cadence. The job checks out only shared code. It never runs the proposed code, downloads PR artifacts or inherits secrets. The PR must be a same-repository `renovate/` branch with one verified commit from the selected bot and bot-applied `renovate` and `automerge-candidate` labels. By default, workflow edits are blocked. Other changes under `.github/` and past or current review holds need a maintainer approval on the current head. Removing a review label does not authorize a merge. Explicit holds still win.

Once CI passes, check the merge job’s aggregate reasons. For `ignored_proposal`, check the bot identity, labels and draft status. For `approval_required`, review that exact revision and run **Merge dependency updates** manually after approval. A stale branch gets a `rebase` request for the next Renovate pass. Recheck the new head. All observed checks and statuses must succeed, including unrelated jobs. Skipped, neutral, pending or failed jobs block merging. The named check must appear exactly once. Avoid duplicate push and PR checks on the same branch and approve the original CI run. External callers can verify up to 300 changed files per PR. The current limit is 100 check runs and 100 statuses per head. Enable squash merging in the caller. GitHub's native auto-merge setting is optional.

The job returns `merged-sha` only after verifying the squash commit and its parent. A merge using the temporary token ordinarily does not trigger push workflows. If your project needs a post-merge build, use a separate caller job that checks this output against the current default branch before dispatch. Keep project-specific build and release permissions out of the merger. If post-merge verification fails, check the merged PR and its squash parent before manually starting any missing build. A later sweep only sees open PRs.

#### Opt in to checked majors and workflow pins

For projects with representative CI, replace `github>FutureDevGuys/.github:mend` with `github>FutureDevGuys/.github:mend-majors`. This changes the default for new major updates and applies a three-day release age gate. The App labels them `checked-major` and the same merger evaluates them. Replacements and project-specific `manual-review` rules still require approval. Existing review holds survive the switch. Keep explicit holds on dependencies that need migrations or integration tests your CI doesn't run.

For the Actions or central writer, add `github>FutureDevGuys/.github:checked-majors` to the repository's `extends` list alongside its existing policy. This is the same opt-in used by `mend-majors`. A named required check must be configured for unattended majors. Projects without one keep the approval gate. The built-in Actions writer still excludes workflow files.

Independently, set `workflow-pin-check: check.yml` alongside `trusted-bot-id: '29139614'` in the example above. Preview first. Use your PR workflow filename. The merger checks the full files at both commits. Every new pin must also change in that PR workflow, which keeps release-only pins out of unattended merges. It accepts only version changes in existing workflow files, either newer numeric Ubuntu runners such as `runs-on: ubuntu-26.04` or already pinned `actions/*` steps using a full SHA and numeric tag comment such as `# v7`. The new digest must resolve from that tag. A moved tag, other owner, reusable workflow reference, mixed file change or edit to commands or permissions prevents automatic merging. A `workflow_merge_denied` result means GitHub refused the merge. Review repository permissions before trying again. Ensure the required check exercises the affected versions. A successful test job alone cannot validate every deployment job.

Both hosted presets inherit the same grouping, release-age rules, custom managers, pinning and PR limits as the organization runner. Hosted rebases are on demand to reduce repeat CI. Mend controls credentials, caching, scheduling and infrastructure. Keep the central runner for approved post-upgrade commands or encrypted recovery. For an organization-wide onboarding default, point `renovate-config/default.json` in that organization at your chosen preset using [Renovate's discovery convention](https://docs.renovatebot.com/config-overview/#onboarding-config). Existing repositories still need their own merge caller and exact CI check.

### Latest Docker images

Use normal Compose syntax: `image: vendor/application:latest@sha256:<current-digest>`. Renovate's built-in Compose manager updates the digest while preserving `latest`. The shared preset enables digest pinning and applies no release-age delay to digest updates. A plain `latest` tag is initially pinned by Renovate; no executable comment or per-image central rule is needed. A Git-backed deployment owner can deploy the merged change through its normal webhook.

### Version annotations

The shared regex manager supports `# renovate: datasource=github-releases depName=owner/repo` followed by a YAML field such as `my_tool_version: "v1.2.3"`. Field names end in `_version` or `_VERSION`; this is for versions not already understood by a native manager. It does not turn arbitrary Compose comments into policy directives.

### Optional repository-owned hooks

Native `postUpgradeTasks` are opt-in. The shared runtime permits only a fixed Python command form that verifies a repo-owned script's SHA-256 before execution, clears its inherited environment, and supplies one literal argument. The approved relative path, hash, argument, and output `fileFilters` live in that repository's `renovate.json`, and must be updated alongside its script. The command-pattern contract is tested in `.github/tests/test_dependency_pipeline.py`. This is a source-integrity and credential-environment boundary, not a sandbox for untrusted repository owners. Do not enable arbitrary shell commands in the shared runner.

### Privacy and API limits

The public central workflow reads private source and metadata in plaintext on the runner. GitHub users with [read access to the public workflow repository](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/download-workflow-artifacts) can download its artifacts. Encryption protects saved payloads. Job names, inputs, console output, summaries, artifact names, sizes and timing remain visible. Keep private names out of dispatch inputs. Use only trusted repositories, reviewed workflow revisions and approved hooks. Steps on one runner share a filesystem. Step-specific credentials reduce exposure without providing isolation.

A private repository calling a public reusable workflow keeps the run in the caller's context. [Billing follows the caller](https://docs.github.com/en/actions/reference/workflows-and-actions/reusing-workflow-configurations#how-reusable-workflows-use-runners). This library never forwards a caller's private projects to our public runner. Mend and single-repository callers do not use these public cache artifacts.

Detailed logs and private merge evidence are encrypted before upload; only aggregate outcome counts are published in plaintext. The complete Renovate lookup/HTTP/repository cache is also encrypted and restored between runs. Encryption uses the existing automation credential through GnuPG's standard-input interface, so credential rotation intentionally invalidates older cache/diagnostic artifacts. Administrators with custody of that credential can decrypt retained artifacts with `.github/scripts/private_artifacts.py`; never paste the credential into arguments or logs.

The runtime passes both the platform token and `GITHUB_COM_TOKEN`, with an explicit authenticated GitHub host rule. A dedicated `GITHUB_COM_TOKEN` secret is used when present, otherwise the existing platform token is reused. This avoids anonymous GitHub API limits during preset/changelog/tool lookup. The low per-repository PR creation rate and complete persistent cache reduce repeat work. Open review-held PRs do not consume a concurrent-PR or branch cap, so they cannot starve routine updates; the API-budget guard and runtime timeout still bound each run. Only the two newest encrypted cache snapshots are retained, avoiding storage growth from four runs per day; private diagnostics expire separately after seven days. Network/server failures get one bounded retry; authentication/configuration failures and exhausted API budgets do not trigger a futile retry loop. Scheduled runs provide recovery after provider outages or quota resets.

### How the central runner saves work

The shared preset is `renovate-config.json`; `.github/renovate-config.js` contains runtime configuration only. Eligible organization repositories opt in with the minimal dependency-automation marker below. They inherit the shared defaults without needing a local Renovate configuration. Repositories can add ordinary `renovate.json` package rules for their own approval requirements, disabled managers, or native post-upgrade tasks.

The central pipeline runs Renovate every six hours, then immediately runs the central merge sweep. The sweep also runs hourly for recovery. Renovate creates signed commits and labels candidates; the separate merge owner verifies repository and author identity, current base/head, all observed check/status results, GitHub mergeability, and merge postconditions. It can refresh a trusted branch and re-evaluate it in the same run. Conflicts or unsigned branches blocked by repository protection request native Renovate reconstruction, with at most one targeted recovery run in a dispatch chain. Signature enforcement follows each repository's protection; a native GitHub rebase that loses a signature does not introduce a new global hold on repositories without that requirement.

The organization marker stays manual. Each scheduled scan checks the full inventory, including unchanged repositories, because a new upstream release can appear without a local commit. A transient retry skips repositories with an explicit successful completion and no reported error. Missing completion evidence keeps a repository in the retry. Ambiguous or global errors retain the full retry set. The original one-retry cap, rate guards and merge follow-up still apply.

The merge sweep can defer commit and file pagination for a clean, current branch waiting on a human. It still prepares stale or blocked branches, verifies exact-head approval and reloads the evidence before a merge. Never disable required checks to save minutes. A private caller or downstream private PR job can still consume the owner's included compute.

Automatic recovery passes only the originating run ID. The next job downloads the encrypted evidence, extracts the nonempty target list privately and validates it against fresh marker discovery. If the evidence is unavailable, invalid or stale, let the next scheduled scan recover. Never type private repository names in dispatch inputs. For a manual test, choose `dryRun: full` and a public adopter or leave the selection blank. Leave both recovery fields at their defaults.

The cache is compressed once, encrypted, uploaded without extra compression and restored in one pass into a private staging directory. Use an empty or absent destination for restore. Encryption protects stored artifacts. The runner processes plaintext while executing, so keep sensitive inputs and diagnostics out of public workflow logs.

## Central runner secrets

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
