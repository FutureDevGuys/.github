import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/renovate-repository.yml"
CALLER = "example/my-app"


class RepositoryWorkflow(unittest.TestCase):
    def setUp(self):
        self.workflow = json.loads(subprocess.check_output(["yq", "-o=json", ".", WORKFLOW]))
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / "docker").symlink_to(ROOT / ".github/tests/fixtures/renovate_docker.py")
        self.capture = self.root / "command.json"

    def invoke(self, mode="full", token="fixture", reported=CALLER, fail="", workflow=None):
        step = (workflow or self.workflow)["jobs"]["renovate"]["steps"][-1]
        return subprocess.run(
            ["bash", "-ec", step["run"]], cwd=ROOT, text=True, capture_output=True,
            env={"PATH": f"{self.root}:{os.environ['PATH']}", "CAPTURE": str(self.capture),
                 "GITHUB_REPOSITORY": CALLER, "REPORTED_REPO": reported, "FAIL": fail,
                 "RENOVATE_DRY_RUN": mode, "RENOVATE_TOKEN": token,
                 "USE_ACTIONS_TOKEN": step["env"].get("USE_ACTIONS_TOKEN", "")},
        )

    def test_default_preview_runs_pinned_policy_only_for_caller(self):
        self.assertEqual(list(self.workflow["on"]), ["workflow_call"])
        call = self.workflow["on"]["workflow_call"]
        self.assertIs(call["inputs"]["dry-run"]["default"], True)
        self.assertEqual(list(call["secrets"]), ["RENOVATE_TOKEN"])
        self.assertEqual(set(self.workflow["permissions"].values()), {"read"})
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("8 dependencies in 3 files", result.stdout)
        self.assertIn("would create 1", result.stdout)
        self.assertIn("::warning::Some package lookups failed", result.stdout)
        self.assertNotIn("private", result.stdout + result.stderr)
        self.assertNotIn("sensitive", result.stdout)
        command = json.loads(self.capture.read_text())
        self.assertIn("RENOVATE_DRY_RUN", command["args"])
        self.assertNotIn("fixture", str(command))
        self.assertIn(command["args"][-1], (ROOT / ".github/workflows/renovate.yml").read_text())
        config = command["config"]
        self.assertEqual(config["repositories"], [CALLER])
        self.assertFalse(config["autodiscover"])
        self.assertEqual(config["force"], {"automerge": False, "platformAutomerge": False})
        preset = json.loads((ROOT / "renovate-config.json").read_text())
        self.assertEqual(config["packageRules"], preset["packageRules"])
        self.assertEqual(config["globalExtends"], preset["extends"])

    def test_failed_process_overrides_done_without_exposing_logs(self):
        result = self.invoke(fail="yes")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("configuration_or_authentication", result.stderr)
        self.assertNotIn("private", result.stderr + result.stdout)

    def test_write_requires_token_and_omits_preview_flag(self):
        self.assertNotEqual(self.invoke(mode="off", token="").returncode, 0)
        self.assertNotEqual(self.invoke(mode="").returncode, 0)
        self.assertFalse(self.capture.exists())
        self.assertEqual(self.invoke(mode="off").returncode, 0)
        self.assertNotIn("RENOVATE_DRY_RUN", json.loads(self.capture.read_text())["args"])

    def test_temporary_token_caller_uses_same_runner_without_workflow_updates(self):
        workflow = json.loads(subprocess.check_output([
            "yq", "-o=json", ".", WORKFLOW.with_name("renovate-repository-pr.yml"),
        ]))
        self.assertEqual(workflow["on"], {"workflow_call": None})
        self.assertEqual(workflow["permissions"], {
            "contents": "write", "issues": "write", "pull-requests": "write",
            "statuses": "write", "checks": "read",
        })
        job = workflow["jobs"]["renovate"]
        self.assertTrue(job["if"].startswith("github.event_name == 'schedule' ||"))
        guard = job["steps"][1]
        self.assertIn("github.event.repository.default_branch", guard["env"]["DEFAULT_BRANCH"])
        for ref in ("refs/heads/trunk", "refs/heads/Trunk", "refs/tags/trunk"):
            check = subprocess.run(["bash", "-ec", guard["run"]],
                                   env={"GITHUB_REF": ref, "DEFAULT_BRANCH": "trunk"})
            self.assertEqual(check.returncode == 0, ref == "refs/heads/trunk")
        self.assertNotIn("pull_request", job["if"])
        self.assertEqual(job["steps"][0], self.workflow["jobs"]["renovate"]["steps"][0])
        env = job["steps"][-1]["env"]
        self.assertEqual(env["RENOVATE_TOKEN"], "${{ github.token }}")
        result = self.invoke(mode=env["RENOVATE_DRY_RUN"], workflow=workflow)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Created 1", result.stdout)
        command = json.loads(self.capture.read_text())
        self.assertNotIn("RENOVATE_DRY_RUN", command["args"])
        config = command["config"]
        self.assertEqual(config["repositories"], [CALLER])
        self.assertFalse(config["force"]["automerge"])
        self.assertEqual(config["rebaseWhen"], "auto")
        self.assertIn({"matchMessage": "Pull request creation error", "newLogLevel": "warn"},
                      config["logLevelRemap"])
        refusal = self.invoke(mode="off", fail="pr", workflow=workflow)
        self.assertNotEqual(refusal.returncode, 0)
        self.assertIn("Actions PR settings", refusal.stderr)
        self.assertNotIn("private", refusal.stdout + refusal.stderr)
        self.assertEqual(config["packageRules"][-1], {
            "matchFileNames": [".github/workflows/**"], "enabled": False,
        })

    def test_success_for_another_repository_does_not_count(self):
        self.assertNotEqual(self.invoke(reported="other/app").returncode, 0)
