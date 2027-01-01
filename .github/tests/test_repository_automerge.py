"""Exercise the reusable merger from its event file through the GitHub API boundary."""
from contextlib import redirect_stdout
from copy import deepcopy
import base64
import io
import json
import os
import subprocess
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from test_dependency_pipeline import FakeGitHub, ROOT
import automerge_repository as merger


class CallerAPI(FakeGitHub):
    def __init__(self):
        super().__init__()
        self.content = {}
        self.repository = "example/project"
        self.repo = {"id": 42, "node_id": "R_example", "owner": {"login": "example"},
                     "full_name": self.repository, "default_branch": "stable", "allow_squash_merge": True}
        self.bot = {"id": 41898282, "login": "github-actions[bot]", "type": "Bot",
                    "node_id": "MDM6Qm90NDE4OTgyODI="}
        self.pr["head"]["repo"] = deepcopy(self.repo)
        self.pr["base"].update(repo=deepcopy(self.repo), ref="stable")
        self.pr["user"] = self.bot
        self.pr["labels"].append({"name": "renovate"})
        self.events = [{"event": "labeled", "actor": self.bot, "label": label} for label in self.pr["labels"]]
        self.commits[0].update(author=self.bot, committer={"id": 19864447}, parents=[{"sha": self.base}])
        self.commits[0]["commit"].update(
            author={"name": "github-actions[bot]", "email": "41898282+github-actions[bot]@users.noreply.github.com"},
            committer={"name": "GitHub", "email": "noreply@github.com"})
        self.checks = {"total_count": 1, "check_runs": [{
            "head_sha": self.head, "name": "verify", "status": "completed",
            "conclusion": "success", "app": {"slug": "github-actions"},
        }]}

    def pages(self, path):
        if "/pulls?" in path:
            return [deepcopy(self.pr)]
        return super().pages(path)

    def api(self, path, method="GET", data=None):
        if "/contents/" in path:
            ref = path.split("?ref=")[1]
            content = self.content.get(path, self.content[ref])
            return {"type": "file", "encoding": "base64", "content": base64.b64encode(content.encode()).decode()}
        if path == "repos/actions/checkout/commits/tags/v7":
            return {"sha": "3" * 40}
        if path.startswith("repos/actions/checkout/commits/tags/"):
            raise merger.ApiError(404)
        if path == f"user/{self.bot['id']}":
            return self.bot
        if path == "repos/example/project":
            return self.repo
        if path.endswith("/commits/stable"):
            return {"sha": self.merge if self.pr["merged"] else self.base}
        return super().api(path, method, data)


class RepositoryMergeTests(unittest.TestCase):
    def setUp(self):
        self.api = CallerAPI()
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.event = Path(directory.name) / "event"
        self.output = Path(directory.name) / "output"
        self.run_event = {"event": "pull_request", "conclusion": "success", "head_repository": {"id": 42},
                          "head_sha": self.api.head, "head_branch": self.api.pr["head"]["ref"]}
        self.env = dict(GITHUB_EVENT_NAME="workflow_run", GITHUB_EVENT_PATH=str(self.event),
                        GITHUB_OUTPUT=str(self.output), GITHUB_REF="refs/heads/stable",
                        GITHUB_REPOSITORY_ID="42", GITHUB_REPOSITORY="example/project",
                        GITHUB_SHA=self.api.base, TRUSTED_BOT_ID="41898282", REQUIRED_CHECK="verify", DRY_RUN="false")

    def invoke(self, expected=0):
        self.event.write_text(json.dumps({"workflow_run": self.run_event}))
        output = io.StringIO()
        with patch.dict(os.environ, self.env, clear=True), redirect_stdout(output), patch.object(
                merger, "GitHub", return_value=self.api):
            self.assertEqual(merger.main(), expected, output.getvalue())
        self.assertNotIn("example/project", output.getvalue())
        return output.getvalue()

    def assert_no_writes(self):
        self.assertFalse(self.output.exists())
        self.assertTrue(all(op[0] == "GET" for op in self.api.operations))

    def test_successful_ci_merges_exact_head_and_reports_verified_sha(self):
        self.assertIn("merge_verified", self.invoke())
        self.assertTrue(self.api.assert_expected_merge)
        self.assertEqual(self.output.read_text(), f"merged-sha={self.api.merge}\n")
        self.assertEqual([op[0] for op in self.api.operations if op[0] != "GET"], ["PUT"])

    def test_documented_caller_schedules_serialized_retries_after_pending_checks(self):
        workflow = ROOT / ".github/workflows/automerge-repository.yml"
        shared = json.loads(subprocess.check_output(["yq", "-o=json", ".", workflow]))
        job = shared["jobs"]["sweep"]
        self.assertEqual(job["concurrency"], {
            "group": "renovate-repository-merge-${{ github.repository }}", "cancel-in-progress": False,
        })
        example = (ROOT / "README.md").read_text().split("#### Optional checked merges")[1]
        caller = json.loads(subprocess.check_output(
            ["yq", "-o=json", "."], input=example.split("```yaml")[1].split("```")[0].encode()))
        self.assertTrue(caller["on"]["schedule"])
        self.assertIn(workflow.name + "@", caller["jobs"]["merge"]["uses"])
        self.assertIn("github.event_name == 'schedule'", job["if"])
        inputs = shared["on"]["workflow_call"]["inputs"]
        self.assertEqual(inputs["trusted-bot-id"]["default"], "41898282")
        self.assertFalse(inputs["workflow-pin-check"]["default"])
        self.assertEqual(job["steps"][-1]["env"]["WORKFLOW_PIN_CHECK"], "${{ inputs.workflow-pin-check }}")
        check = self.api.checks["check_runs"][0]
        check.update(status="in_progress", conclusion=None)
        self.assertIn("check_pending", self.invoke())
        self.assert_no_writes()
        self.env.update(GITHUB_EVENT_NAME="schedule")
        check.update(status="completed", conclusion="success")
        self.assertIn("merge_verified", self.invoke())

    def test_documented_mend_route_accepts_only_the_selected_app(self):
        docs = (ROOT / "README.md").read_text()
        config = json.loads(docs.split("#### Hosted Renovate on Mend")[1].split("```json")[1].split("```")[0])
        self.assertEqual(config["extends"], ["github>FutureDevGuys/.github:mend"])
        hosted = json.loads((ROOT / "mend.json").read_text())
        self.assertEqual(hosted["extends"], ["github>FutureDevGuys/.github:renovate-config"])
        self.assertFalse(hosted["automerge"])
        self.assertEqual(hosted["rebaseWhen"], "auto")
        self.assertTrue({"prConcurrentLimit", "branchConcurrentLimit"}.isdisjoint(hosted))
        example = docs.split("#### Optional checked merges")[1].split("```yaml")[1].split("```")[0]
        job = json.loads(subprocess.check_output(["yq", "-o=json", "."], input=example.encode()))["jobs"]["merge"]
        self.assertEqual(job["permissions"]["statuses"], "read")
        inputs = job["with"]
        self.assertEqual(inputs["trusted-bot-id"], "29139614")
        self.env.update(TRUSTED_BOT_ID=inputs["trusted-bot-id"], REQUIRED_CHECK=inputs["required-check"],
                        DRY_RUN=json.dumps(inputs["dry-run"]))
        # GitHub's web-flow signed App commit format. Preserve the original
        # Actions proposal to check the previous writer is not trusted too.
        bot = dict(self.api.bot, login="renovate[bot]", id=29139614, node_id="MDM6Qm90MjkxMzk2MTQ=")
        self.api.bot = bot
        self.assertIn("ignored_proposal", self.invoke())
        self.api.pr["user"] = bot
        self.api.commits[0]["author"] = bot
        self.api.commits[0]["commit"]["author"].update(
            name=bot["login"], email="29139614+renovate[bot]@users.noreply.github.com")
        self.assertIn("missing_bot_labels", self.invoke())
        for event in self.api.events:
            event["actor"] = bot
        self.assertIn("would_merge", self.invoke())
        self.assert_no_writes()
        self.env.update(DRY_RUN="false")
        self.assertIn("merge_verified", self.invoke())
        self.assertEqual(self.output.read_text(), f"merged-sha={self.api.merge}\n")

    def test_preview_never_writes_even_for_stale_proposals(self):
        self.env.update(DRY_RUN="true", GITHUB_EVENT_NAME="workflow_dispatch")
        self.assertIn("would_merge", self.invoke())
        self.api.behind = True
        self.api.pr["base"]["sha"] = "9" * 40
        self.assertIn("would_request_rebase", self.invoke())
        self.assert_no_writes()

    def test_stale_proposal_asks_renovate_once_without_rewriting(self):
        self.api.behind = True
        self.api.pr["base"]["sha"] = "9" * 40
        self.invoke()
        self.invoke()
        self.assertEqual([op[0] for op in self.api.operations if op[0] != "GET"], ["POST"])
        self.assertFalse(self.output.exists())

    def test_other_heads_forks_invalid_triggers_and_nondefault_dispatch_cannot_merge(self):
        self.run_event["head_sha"] = "9" * 40
        self.invoke()
        self.run_event["head_sha"] = self.api.head
        self.run_event["head_repository"]["id"] = 100
        self.invoke(1)
        self.env.update(GITHUB_EVENT_NAME="pull_request_target")
        self.invoke(1)
        self.env.update(GITHUB_EVENT_NAME="workflow_dispatch", GITHUB_REF="refs/heads/Stable")
        self.invoke(1)
        self.assert_no_writes()

    def test_forged_identity_unverified_commit_and_missing_bot_labels_cannot_merge(self):
        self.api.pr["head"]["repo"]["id"] = 99
        self.assertIn("ignored_proposal", self.invoke())
        self.api.pr["head"]["repo"]["id"] = 42
        self.api.commits[0]["commit"]["verification"]["verified"] = False
        self.assertIn("unverified_proposal", self.invoke())
        self.api.commits[0]["commit"]["verification"]["verified"] = True
        self.api.events.clear()
        self.assertIn("missing_bot_labels", self.invoke())
        self.assert_no_writes()

    def test_required_check_and_late_hold(self):
        self.env.update(REQUIRED_CHECK="different")
        self.assertIn("required_check_missing", self.invoke())
        self.env.update(REQUIRED_CHECK="verify")
        self.api.pr_reads = 0
        self.api.change_labels_at_boundary = True
        self.assertIn("explicit_hold", self.invoke())
        self.assert_no_writes()

    def test_hold_capitalization_never_releases_a_proposal(self):
        for label in ("Do-Not-Merge", "Contract-Failing", "Manual-Review"):
            with self.subTest(label=label):
                self.api = CallerAPI()
                self.api.pr["labels"].append({"name": label})
                expected = "approval_required" if label == "Manual-Review" else "explicit_hold"
                self.assertIn(expected, self.invoke())
                self.assert_no_writes()
        self.api = CallerAPI()
        self.api.events.append({"event": "labeled", "actor": self.api.bot, "label": {"name": "Migration-Required"}})
        self.assertIn("approval_required", self.invoke())
        self.assert_no_writes()

    def test_review_label_removal_and_bot_review_cannot_release_hold(self):
        self.api.events.append({"event": "labeled", "actor": self.api.bot, "label": {"name": "manual-review"}})
        self.api.reviews = [{"user": self.api.bot, "commit_id": self.api.head, "state": "APPROVED"}]
        self.assertIn("approval_required", self.invoke())
        self.assert_no_writes()
        self.api.reviews[0]["user"] = {"login": "owner", "type": "User"}
        self.assertIn("merge_verified", self.invoke())

    def test_app_writer_requires_matching_bot_user_and_signature(self):
        self.api.bot.update(id=1234, login="project[bot]", node_id="BOT_1234", type="User")
        self.env.update(TRUSTED_BOT_ID="1234")
        self.invoke(1)
        self.api.bot.update(type="Bot")
        self.assertIn("untrusted_commit_identity", self.invoke())
        self.assert_no_writes()
        self.api.commits[0]["commit"]["author"].update(
            name="project[bot]", email="1234+project[bot]@users.noreply.github.com")
        self.assertIn("merge_verified", self.invoke())

    def test_scheduled_sweep_merges_one_then_queues_two_newly_stale_heads(self):
        self.env.update(GITHUB_EVENT_NAME="schedule")
        proposals = [self.api, CallerAPI(), CallerAPI()]
        for number, proposal in enumerate(proposals[1:], 2):
            proposal.pr["number"] = number
            proposal.head = proposal.pr["head"]["sha"] = str(number) * 40
            proposal.commits[0]["sha"] = proposal.head
            proposal.behind = True

        def pages(path):
            if "/pulls?" in path:
                return [deepcopy(proposal.pr) for proposal in proposals]
            return FakeGitHub.pages(proposals[int(path.split("/")[4]) - 1], path)

        request = self.api.api

        def route(path, method="GET", data=None):
            for proposal in proposals[1:]:
                number = proposal.pr["number"]
                if path.endswith(f"/pulls/{number}"):
                    return deepcopy(proposal.pr)
                if path.endswith(f"/issues/{number}/labels") or path.endswith("..." + proposal.head):
                    return proposal.api(path, method, data)
            return request(path, method, data)

        with patch.object(self.api, "api", side_effect=route), patch.object(self.api, "pages", side_effect=pages):
            self.assertIn("merge_verified", self.invoke())
        self.assertEqual(self.output.read_text(), f"merged-sha={self.api.merge}\n")
        writes = [(method, data) for p in proposals for method, _, data in p.operations if method != "GET"]
        self.assertEqual(writes, [("PUT", {"sha": self.api.head, "merge_method": "squash"}),
                                  ("POST", {"labels": ["rebase"]}), ("POST", {"labels": ["rebase"]})])

    def test_recovery_timeout_preserves_the_verified_build_target(self):
        self.env.update(GITHUB_EVENT_NAME="schedule")
        pages = self.api.pages
        request = self.api.api

        def list_proposals(path):
            if "/pulls?" in path:
                return [deepcopy(self.api.pr), dict(self.api.pr, number=2)]
            return pages(path)

        def timeout(path, method="GET", data=None):
            if path.endswith("/pulls/2"):
                raise TimeoutError
            return request(path, method, data)

        with patch.object(self.api, "api", side_effect=timeout), patch.object(self.api, "pages", side_effect=list_proposals):
            self.assertIn("::warning::", self.invoke())
        self.assertEqual(self.output.read_text(), f"merged-sha={self.api.merge}\n")

    def test_new_default_branch_commit_defers_merge(self):
        self.env.update(GITHUB_SHA="c" * 40)
        self.assertIn("central_authority_advanced", self.invoke())
        self.assert_no_writes()

    def test_unexpected_squash_parent_fails_without_emitting_build_target(self):
        request = self.api.api

        def concurrent_update(path, method="GET", data=None):
            response = request(path, method, data)
            if path.endswith("/commits/" + self.api.merge):
                response["parents"] = [{"sha": "9" * 40}]
            return response

        with patch.object(self.api, "api", side_effect=concurrent_update):
            self.assertIn("merge_postcondition_unknown", self.invoke(1))
        self.assertFalse(self.output.exists())

    def test_workflow_edits_block_and_composite_actions_require_review(self):
        self.api.files = [{"filename": ".github/workflows/test.yml"}]
        self.assertIn("workflow_change", self.invoke())
        self.api.files = [{"filename": ".github/actions/setup/action.yml"}]
        self.assertIn("approval_required", self.invoke())
        self.assert_no_writes()

    def workflow_fixture(self):
        self.env.update(WORKFLOW_PIN_CHECK="test.yml")
        self.api.files = [{"filename": ".github/workflows/test.yml", "status": "modified"}]
        old = f"""jobs:
  test:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@{'1'*40} # v6
      - run: |
          runs-on: ubuntu-24.04
"""
        self.api.content[self.api.base] = old
        self.api.content[self.api.head] = old.replace("24.04", "26.04", 1).replace("1"*40+" # v6", "3"*40+" # v7")
        self.assertIn("workflow_change", self.invoke())
        self.env.update(TRUSTED_BOT_ID="29139614")
        self.api.bot.update(id=29139614, login="renovate[bot]", node_id="MDM6Qm90MjkxMzk2MTQ=")
        self.api.commits[0]["commit"]["author"].update(
            name="renovate[bot]", email="29139614+renovate[bot]@users.noreply.github.com")

    def test_only_opted_in_mend_pins_can_merge_after_green_ci(self):
        self.workflow_fixture()
        self.env.update(WORKFLOW_PIN_CHECK="")
        self.assertIn("workflow_change", self.invoke())
        self.env.update(WORKFLOW_PIN_CHECK="other.yml")
        self.assertIn("workflow_change", self.invoke())
        self.env.update(WORKFLOW_PIN_CHECK="test.yml", DRY_RUN="true")
        self.assertIn("would_merge", self.invoke())
        self.env.update(DRY_RUN="false")
        check = self.api.checks["check_runs"][0]
        check["conclusion"] = "failure"
        self.assertNotIn("merge_verified", self.invoke())
        check["conclusion"] = "success"
        self.assert_no_writes()
        self.assertIn("merge_verified", self.invoke())
        self.assertTrue(self.api.assert_expected_merge)

    def test_workflow_opt_in_cannot_override_review_or_admit_other_edits(self):
        self.workflow_fixture()
        valid = self.api.content[self.api.head]
        for content in (valid.replace("actions/", "other/"), valid.replace("checkout", "upload-artifact"),
                        valid.replace("3"*40, "4"*40), valid.replace("26.04", "22.04"), valid.replace("# v7", "# v8"),
                        valid.replace("24.04", "26.04"), valid + "permissions: write-all\n"):
            self.api.content[self.api.head] = content
            self.assertIn("workflow_change", self.invoke())
        self.api.content[self.api.head] = valid
        self.api.files.append({"filename": "README.md", "status": "modified"})
        self.api.pr["changed_files"] = 2
        self.assertIn("workflow_change", self.invoke())
        self.api.files.pop()
        self.api.pr["changed_files"] = 1
        self.api.files[0]["status"] = "renamed"
        self.assertIn("workflow_change", self.invoke())
        self.api.files[0]["status"] = "modified"
        self.api.events.append({"event": "labeled", "actor": self.api.bot, "label": {"name": "manual-review"}})
        self.assertIn("approval_required", self.invoke())
        self.assert_no_writes()

    def test_every_new_pin_must_also_change_in_the_test_workflow(self):
        self.workflow_fixture()
        self.api.files.append({"filename": ".github/workflows/release.yml", "status": "modified"})
        self.api.pr["changed_files"] = 2
        key = "repos/example/project/contents/.github/workflows/release.yml?ref=" + self.api.head
        self.api.content[key] = self.api.content[self.api.head].replace("26.04", "28.04")
        self.assertIn("workflow_change", self.invoke())
        self.assert_no_writes()
        del self.api.content[key]
        self.assertIn("merge_verified", self.invoke())

    def test_denied_workflow_merge_is_a_per_proposal_result(self):
        self.workflow_fixture()
        request = self.api.api

        def deny(path, method="GET", data=None):
            if path.endswith("/merge"):
                raise merger.ApiError(403)
            return request(path, method, data)

        with patch.object(self.api, "api", side_effect=deny):
            self.assertIn("workflow_merge_denied", self.invoke())
        self.assertFalse(self.output.exists())
