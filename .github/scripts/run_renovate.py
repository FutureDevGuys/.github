#!/usr/bin/env python3
"""Run the pinned native Renovate image with private logs and bounded recovery."""

from __future__ import annotations

from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import time
from urllib.parse import urlsplit


ENVIRONMENT = (
    "RENOVATE_TOKEN", "GITHUB_COM_TOKEN", "RENOVATE_CONFIG_PRESET", "RENOVATE_REPOSITORIES",
    "RENOVATE_DRY_RUN", "RENOVATE_REPOSITORY_CACHE", "RENOVATE_GIT_PRIVATE_KEY", "RENOVATE_GIT_AUTHOR",
    "RENOVATE_GIT_IGNORED_AUTHORS",
    "DOCKERHUB_USERNAME", "DOCKERHUB_TOKEN", "GHCR_USERNAME", "GHCR_TOKEN",
)


def classify_failure(log: str) -> str:
    text = log.lower()
    if any(value in text for value in ("rate limit", "rate-limit", "toomanyrequests", "http 429")):
        return "rate_limit"
    if any(value in text for value in ("config-validation", "config-presets-invalid", "invalid token", "bad credentials", "unauthorized")):
        return "configuration_or_authentication"
    if any(value in text for value in ("etimedout", "econnreset", "socket hang up", "external-host-error", "status code 500", "status code 502", "status code 503", "status code 504")):
        return "transient_provider_failure"
    return "execution_failure"



def error_http_counts(log: str) -> Counter[tuple[str, str]]:
    """Count structured HTTP evidence from error records, not causal diagnoses."""
    counts: Counter[tuple[str, str]] = Counter()
    for line in log.split("\n"):
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if not isinstance(record, dict) or type(record.get("level")) is not int or record["level"] < 50:
            continue
        # Shape pinned by Renovate 44.14.7's err-serializer snapshot.
        err = record.get("err")
        response = err.get("response") if isinstance(err, dict) else None
        if not isinstance(response, dict) and isinstance(err, dict) and isinstance(err.get("err"), dict):
            # ExternalHostError retains one nested HttpError as its err field.
            err = err["err"]
            response = err.get("response")
        if not isinstance(response, dict):
            continue
        status = response.get("statusCode")
        if type(status) is not int or not 100 <= status <= 599:
            continue
        options = err.get("options")
        raw_url = options.get("url") if isinstance(options, dict) else None
        try:
            host = urlsplit(raw_url).hostname if isinstance(raw_url, str) else None
        except ValueError:
            host = None
        provider = {
            "api.github.com": "github", "github.com": "github",
            "registry-1.docker.io": "docker_hub", "auth.docker.io": "docker_hub",
            "index.docker.io": "docker_hub", "hub.docker.com": "docker_hub",
            "ghcr.io": "ghcr", "registry.npmjs.org": "npm",
        }.get(host, "unknown")
        status_label = str(status) if status in (401, 403, 429, 500, 502, 503, 504) else "other"
        counts[provider, status_label] += 1
    return counts


def retry_targets(repositories: list[str], log: str) -> list[str]:
    """Only skip proven successes when every error belongs to a selected repo."""
    selected = set(repositories)
    finished = set()
    failed = set()
    for line in log.split("\n"):
        try:
            event = json.loads(line)
        except ValueError:
            continue  # Docker pull progress is not JSON.
        if not isinstance(event, dict):
            continue
        repo = event.get("repository")
        level = event.get("level")
        if type(level) is int and level >= 50:
            if not isinstance(repo, str) or repo not in selected:
                return repositories
            failed.add(repo)
        if event.get("msg") == "Repository finished" and isinstance(repo, str):
            if event.get("result") == "done":
                finished.add(repo)
            else:
                failed.add(repo)
    if not failed.intersection(selected):
        return repositories
    return [repo for repo in repositories if repo in failed or repo not in finished]


def validated_image(image: str) -> str:
    if not re.fullmatch(r"renovate/renovate:[0-9]+\.[0-9]+\.[0-9]+@sha256:[a-f0-9]{64}", image):
        raise ValueError("Renovate runtime must have an exact tag and digest")
    return image


def main() -> int:
    workspace = Path(os.environ["GITHUB_WORKSPACE"]).resolve()
    private = Path(os.environ["RUNNER_TEMP"]) / "dependency-private"
    private.mkdir(mode=0o700, exist_ok=True)
    cache = Path("/tmp/renovate/cache")
    image = validated_image(os.environ["RENOVATE_IMAGE"])
    receipt = json.loads((workspace / "dependency-automation-adopters.json").read_text())
    targets = receipt["selected_repositories"]
    if not targets:
        raise ValueError("Renovate requires explicit repository targets")
    os.environ["GITHUB_COM_TOKEN"] = os.environ.get("GITHUB_COM_TOKEN") or os.environ["RENOVATE_TOKEN"]
    os.environ["GH_TOKEN"] = os.environ["RENOVATE_TOKEN"]
    last_failure = "execution_failure"
    for attempt in (1, 2):
        os.environ["RENOVATE_REPOSITORIES"] = ",".join(targets)
        limits = json.loads(subprocess.check_output(["gh", "api", "rate_limit"], text=True))
        budgets = [limits["resources"][key] for key in ("core", "graphql")]
        if any(budget["remaining"] < 500 for budget in budgets):
            print("GitHub API budget is low; preserving cache and deferring to the next scheduled run.")
            return 1
        name = f"renovate-{os.environ['GITHUB_RUN_ID']}-{attempt}"
        command = ["docker", "run", "--rm", "--init", "--name", name, "--user", "12021:0"]
        command += ["--volume", f"{cache}:/tmp/renovate/cache"]
        command += ["--volume", f"{workspace / '.github/renovate-config.js'}:/opt/renovate/config.js:ro"]
        for variable in ENVIRONMENT:
            if os.environ.get(variable):
                command += ["--env", variable]
        command += ["--env", "RENOVATE_CONFIG_FILE=/opt/renovate/config.js", "--env", "LOG_LEVEL=info", "--env", "LOG_FORMAT=json", image]
        path = private / f"renovate-attempt-{attempt}.log"
        with path.open("wb") as log:
            path.chmod(0o600)
            try:
                result = subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, timeout=2400)
                status = result.returncode
            except subprocess.TimeoutExpired:
                subprocess.run(["docker", "stop", "--time", "10", name], capture_output=True)
                status = 124
        if status == 0:
            print(f"Renovate completed successfully on attempt {attempt}; detailed logs are encrypted.")
            return 0
        private_log = path.read_text(errors="replace") if status != 124 else ""
        last_failure = "execution_timeout" if status == 124 else classify_failure(private_log)
        print(f"Renovate attempt {attempt} failed: {last_failure}.")
        if status != 124:
            counts = error_http_counts(private_log)
            summary = ", ".join(
                f"{provider}/HTTP {status}: {count}"
                for (provider, status), count in sorted(counts.items())
            )
            print(f"Structured HTTP error counts (separate from retry classification): {summary or 'none'}.")
        if last_failure != "transient_provider_failure" or attempt == 2:
            break
        pending = retry_targets(targets, private_log)
        print(f"Retrying {len(pending)} of {len(targets)} repositories.")
        targets = pending
        time.sleep(30)
    print("Renovate did not complete; cache and private diagnostics will be preserved for recovery.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
