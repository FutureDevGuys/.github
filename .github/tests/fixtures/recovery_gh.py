#!/usr/bin/env python3
"""Stand in for the GitHub CLI at the dispatch and repository API boundary."""
import base64
import json
import os
from pathlib import Path
import shutil
import sys

root = Path(os.environ["RUNNER_TEMP"])
args = sys.argv[1:]
if args[:2] == ["workflow", "run"]:
    (root / "dispatch.json").write_text(json.dumps(args))
elif args[:2] == ["run", "download"]:
    assert args[2] == "765" and args[args.index("--name") + 1] == "automerge-diagnostics-encrypted"
    destination = Path(args[args.index("--dir") + 1])
    destination.mkdir()
    shutil.copyfile(root / "encrypted/automerge.tar.gz.gpg", destination / "automerge.tar.gz.gpg")
elif args[:2] == ["api", "user"]:
    print("1+bot")
elif args[0] == "api":
    path = args[1]
    name = os.environ["GITHUB_REPOSITORY_OWNER"]
    if path.startswith(f"orgs/{name}/repos?"):
        print(json.dumps([[{
            "id": i, "node_id": f"node{i}", "full_name": f"{name}/{repo}",
            "private": i > 1, "default_branch": "main",
        } for i, repo in enumerate((".github", "sensitive", "unrelated"), 1)]]))
    elif path == f"orgs/{name}":
        print(json.dumps({"login": name, "total_private_repos": 2, "public_repos": 1}))
    elif path == f"repos/{name}/.github/commits/main":
        print(os.environ["GITHUB_SHA"])
    elif "/contents/renovate-config.json" in path:
        print("a" * 40)
    elif path.endswith("/commits/main"):
        print(json.dumps({"sha": "a" * 40}))
    elif "/git/trees/" in path:
        print(json.dumps({"truncated": False, "tree": [{
            "path": ".github/workflows/dependency-automation.yml",
            "mode": "100644", "type": "blob", "sha": "b" * 40,
        }]}))
    elif "/git/blobs/" in path:
        marker = Path(".github/tests/fixtures/dependency-automation-caller.yml").read_bytes()
        print(json.dumps({"encoding": "base64", "content": base64.b64encode(marker).decode()}))
    else:
        raise AssertionError(path)
else:
    raise AssertionError(args)
