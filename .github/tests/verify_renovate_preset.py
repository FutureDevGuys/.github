"""Exercise the pinned Renovate CLI against public registry fixtures in lookup mode."""
import json
import os
import shutil
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]


class PresetIntegration(unittest.TestCase):
    def test_major_labels(self):
        subprocess.run(["node", Path(__file__).with_name("verify_major_labels.mjs"), shutil.which("renovate")],
                       check=True, timeout=60)

    def test_grouping(self):
        image = subprocess.check_output(
            ["yq", "-er", ".env.RENOVATE_IMAGE", ROOT / ".github/workflows/renovate.yml"], text=True,
        ).strip()
        version = image.split("@")[0].split(":")[-1]
        self.assertEqual(subprocess.check_output(["renovate", "--version"], text=True).strip(), version)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = json.loads((ROOT / "renovate-config.json").read_text())
            # Keep the public fixture in the same version ranges as registries grow.
            limits = {"ms": "2.1.3", "kleur": "4.1.5", "is-number": "7.0.0", "picomatch": "4.0.3",
                      "semver": "7.7.2", "wrappy": "1.0.2", "psr/log": "3.0.2", "psr/container": "2.0.2"}
            rules = config["packageRules"]
            for package, limit in limits.items():
                rules.append({"matchPackageNames": [package], "allowedVersions": "<=" + limit})
            rules.insert(0, {"matchPackageNames": ["wrappy"], "groupName": "existing tooling"})
            rules.append({"matchPackageNames": ["semver"], "matchUpdateTypes": ["patch"],
                          "addLabels": ["manual-review"]})
            (root / "renovate.json").write_text(json.dumps(config))
            for folder in (root, root / "apps/demo", root / "apps/other"):
                folder.mkdir(parents=True, exist_ok=True)
                (folder / "package.json").write_text(json.dumps({
                    "name": "fixture", "private": True, "version": "1.0.0",
                    "devDependencies": {"ms": "2.1.1", "kleur": "4.1.4", "is-number": "6.0.0",
                                        "semver": "7.7.1", "wrappy": "1.0.0"},
                    "dependencies": {"picomatch": "4.0.1"},
                }))
            (root / "composer.json").write_text(json.dumps({
                "name": "fixture/demo", "require-dev": {"psr/log": "3.0.0", "psr/container": "2.0.0"},
            }))
            result = subprocess.run(
                ["renovate", "--platform=local", "--dry-run=lookup"], cwd=root, text=True,
                env={"PATH": os.environ["PATH"], "HOME": directory, "LOG_LEVEL": "debug", "LOG_FORMAT": "json"},
                capture_output=True, check=True, timeout=120,
            )
        logs = [json.loads(line) for line in result.stdout.splitlines()]
        self.assertFalse([row["msg"] for row in logs if row["level"] >= 40])
        config, = [row["config"] for row in logs if row["msg"] == "packageFiles with updates"]
        self.assertEqual(len(config["npm"]), 3)
        self.assertEqual(len(config["composer"]), 1)
        branches = set()
        for manifest in config["npm"] + config["composer"]:
            updates = {dep["depName"]: dep["updates"][0] for dep in manifest["deps"]}
            if manifest["packageFile"] == "composer.json":
                first, second = "psr/log", "psr/container"
            else:
                first, second = "ms", "kleur"
                self.assertEqual(updates["is-number"]["updateType"], "major")
                self.assertEqual(updates["picomatch"]["updateType"], "patch")
                self.assertEqual(updates["wrappy"]["branchName"], "renovate/existing-tooling")
                for name in ("picomatch", "semver", "is-number", "wrappy"):
                    self.assertNotEqual(updates[first]["branchName"], updates[name]["branchName"])
            self.assertEqual(updates[first]["branchName"], updates[second]["branchName"])
            branches.add(updates[first]["branchName"])
        self.assertEqual(len(branches), 2)


if __name__ == "__main__":
    unittest.main()
