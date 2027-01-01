"""Recognize narrow, version-only Renovate App edits without running PR code."""
import base64
import json
import os
import re
import subprocess

from merge_dependencies import ApiError

WORKFLOW = re.compile(r"\.github/workflows/[\w.-]+\.ya?ml", re.ASCII)
RUNNER = re.compile(rb"( +runs-on: ubuntu-)([0-9]{2})\.04")
ACTION = re.compile(rb"( +(?:- )?uses: actions/([\w.-]+)@)([a-f0-9]{40}) # (v[0-9]+(?:\.[0-9]+){0,2})")


def read_workflow(api, repo, path, ref):
    data = api.api(f"repos/{repo}/contents/{path}?ref={ref}")
    if data["type"] != "file" or data["encoding"] != "base64":
        return []
    return base64.b64decode(data["content"].replace("\n", ""), validate=True).split(b"\n")


def eligible_lines(lines):
    # Exclude lookalikes in shell scripts, descriptions and other scalar values.
    result = subprocess.run(
        ["yq", "-o=json", "[.jobs[] | (.runs-on, .steps[]?.uses) | select(. != null) | line]", "-"],
        input=b"\n".join(lines), capture_output=True, timeout=5, env={"PATH": os.environ.get("PATH", os.defpath)},
    )
    return set(json.loads(result.stdout)) if result.returncode == 0 else set()


def pins_only(api, repo, parent, head, files, check):
    proposed, covered = set(), set()
    for file in files:
        path = file["filename"]
        if not WORKFLOW.fullmatch(path) or file.get("status") != "modified" or "previous_filename" in file:
            return False
        before = read_workflow(api, repo, path, parent)
        after = read_workflow(api, repo, path, head)
        if not before or len(before) != len(after) or before == after:
            return False
        pins = set()
        allowed = eligible_lines(before)
        for number, (old, new) in enumerate(zip(before, after), 1):
            if old == new:
                continue
            if number not in allowed:
                return False
            runner, updated = RUNNER.fullmatch(old), RUNNER.fullmatch(new)
            if runner and updated and runner[1] == updated[1] and runner[2] < updated[2]:
                pins.add(("ubuntu", updated[2]))
                continue
            action, pin = ACTION.fullmatch(old), ACTION.fullmatch(new)
            if not action or not pin or action[1] != pin[1] or action[3] == pin[3]:
                return False
            target = (pin[2], pin[3], pin[4])
            if target not in proposed and target not in pins:
                tag = f"repos/actions/{pin[2].decode()}/commits/tags/{pin[4].decode()}"
                try:
                    if api.api(tag)["sha"] != pin[3].decode():
                        return False
                except ApiError as error:
                    if error.status == 404:
                        return False
                    raise
            pins.add(target)
        proposed.update(pins)
        if path == f".github/workflows/{check}":
            covered.update(pins)
    return bool(proposed) and proposed == covered
