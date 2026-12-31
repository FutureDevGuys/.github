"""Exercise the workflow handoff with real GnuPG and a stand-in for gh."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / "gh").symlink_to(ROOT / ".github/tests/fixtures/recovery_gh.py")
        (self.root / ".github").symlink_to(ROOT / ".github", target_is_directory=True)
        self.env = {
            "PATH": f"{self.root}:{os.environ['PATH']}",
            "GITHUB_RUN_ID": "765", "GITHUB_SHA": "a" * 40, "GITHUB_ENV": str(self.root / "env"),
            "GITHUB_REPOSITORY_OWNER": "FutureDevGuys", "GITHUB_REPOSITORY": "FutureDevGuys/.github",
            "RUNNER_TEMP": str(self.root), "GH_TOKEN": "fixture", "ARTIFACT_ENCRYPTION_KEY": "fixture",
            "REQUESTED_REPOSITORIES": "",
        }
        self.steps = {}
        for name in ("automerge", "renovate"):
            path = ROOT / f".github/workflows/{name}.yml"
            workflow = json.loads(subprocess.check_output(["yq", "-o=json", ".", path]))
            for job in workflow["jobs"].values():
                for step in job["steps"]:
                    if "run" in step:
                        self.steps[step["name"]] = step["run"]
                    if step.get("with", {}).get("path", "").endswith(".gpg"):
                        self.assertEqual(step["with"]["compression-level"], 0)

    def step(self, name, success=True):
        result = subprocess.run(["bash", "-ec", self.steps[name]], env=self.env,
                                cwd=self.root, capture_output=True, text=True)
        self.assertNotIn("sensitive", result.stdout + result.stderr)
        self.assertEqual(result.returncode == 0, success, result.stderr)

    def test_recovery_keeps_names_private_and_revalidates_targets(self):
        folder = self.root / "dependency-private"
        folder.mkdir()
        targets = folder / "recovery-repositories.json"
        targets.write_text('["FutureDevGuys/sensitive"]')
        self.step("Preserve private diagnostics with encryption")
        self.step("Request one targeted Renovate recovery")
        args = json.loads((self.root / "dispatch.json").read_text())
        self.assertNotIn("sensitive", str(args))
        self.assertIn("recoveryRun=765", args)
        self.assertIn("recovery=true", args)
        self.env.update(RECOVERY="true", RECOVERY_RUN="765")
        targets.unlink()
        self.step("Read encrypted recovery targets")
        self.step("Resolve adopters and authenticated source")
        receipt = self.root / "dependency-automation-adopters.json"
        result = json.loads(receipt.read_text())
        self.assertEqual(len(result["repositories"]), 3)
        self.assertEqual(result["selected_repositories"], ["FutureDevGuys/sensitive"])
        receipt.unlink()
        for bad in ("[]", "null", '["FutureDevGuys/no-longer-enrolled"]'):
            (self.root / "recovery" / targets.name).write_text(bad)
            self.step("Resolve adopters and authenticated source", success=False)
            self.assertFalse(receipt.exists())

    def test_invalid_recovery_id_cannot_download_any_artifact(self):
        self.env.update(RECOVERY="true", RECOVERY_RUN="")
        self.step("Read encrypted recovery targets", success=False)
        self.assertFalse((self.root / "recovery-download").exists())
