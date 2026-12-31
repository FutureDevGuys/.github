"""Run the shared policy in the caller's repository without organization discovery."""

import json
import os
from pathlib import Path
import subprocess

from run_renovate import classify_failure, validated_image


def main() -> int:
    if not os.environ.get("RENOVATE_TOKEN"):
        raise SystemExit("Provide a repository-scoped RENOVATE_TOKEN for write mode.")
    repo = os.environ["GITHUB_REPOSITORY"]
    image = subprocess.check_output(
        ["yq", "-er", ".env.RENOVATE_IMAGE", ".github/workflows/renovate.yml"], text=True
    ).strip()
    config = json.loads(Path("renovate-config.json").read_text())
    config.pop("$schema", None)
    config.pop("description", None)
    config.update(
        globalExtends=config.pop("extends"),
        repositories=[repo],
        autodiscover=False,
        onboarding=False,
        requireConfig="optional",
        force={"automerge": False, "platformAutomerge": False},
    )
    if os.environ.get("USE_ACTIONS_TOKEN") == "true":
        # Follow branch protection without rebasing every PR on each base change.
        config["rebaseWhen"] = "auto"
        # GITHUB_TOKEN cannot push workflow edits. Keep local ignorePaths intact.
        config["packageRules"].append({
            "matchFileNames": [".github/workflows/**"], "enabled": False,
        })
    # Renovate 44 can report "done" after a PR creation failure at debug level.
    config.setdefault("logLevelRemap", []).append({
        "matchMessage": "Pull request creation error", "newLogLevel": "warn",
    })
    command = [
        "docker", "run", "--rm", "--init", "--env", "RENOVATE_TOKEN",
        "--env", "RENOVATE_CONFIG", "--env", "LOG_FORMAT=json",
    ]
    mode = os.environ["RENOVATE_DRY_RUN"]
    if mode == "full":
        command.extend(["--env", "RENOVATE_DRY_RUN"])
    elif mode != "off":
        raise SystemExit("Invalid dry-run mode")
    command.append(validated_image(image))
    proposed = 0
    created = 0
    refused = 0
    completed = False
    failure = "execution_failure"
    with subprocess.Popen(
        command, env={**os.environ, "RENOVATE_CONFIG": json.dumps(config)},
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace",
    ) as process:
        for line in process.stdout:
            if failure == "execution_failure":
                failure = classify_failure(line)
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(event, dict) or event.get("repository") != repo:
                continue
            if event.get("msg") == "Package lookup failures":
                print("::warning::Some package lookups failed. Update counts may be incomplete.")
            if event.get("msg") == "Dependency extraction complete":
                totals = event["stats"]["total"]
                print(f"Scanned {int(totals['depCount'])} dependencies in {int(totals['fileCount'])} files.")
            if str(event.get("msg")).startswith("DRY-RUN: Would create PR:"):
                proposed += 1
            if event.get("msg") == "Pull request creation error":
                refused += 1
            if event.get("msg") == "PR created":
                created += 1
            if event.get("msg") == "Repository finished":
                completed = event.get("result") == "done"
    if refused:
        raise SystemExit(f"Failed to create {refused} PR(s). Check bot permissions and Actions PR settings.")
    if process.returncode or not completed:
        raise SystemExit(f"Renovate did not complete for the caller ({failure}).")
    if mode == "full":
        print(f"Dry run would create {proposed} pull requests.")
    else:
        print(f"Created {created} pull requests.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
