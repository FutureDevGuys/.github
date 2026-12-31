#!/usr/bin/env python3
"""Record the container boundary and emit representative JSON logs."""
import json
import os
from pathlib import Path
import sys

Path(os.environ["CAPTURE"]).write_text(json.dumps({
    "args": sys.argv[1:], "config": json.loads(os.environ["RENOVATE_CONFIG"]),
}))
repo = os.environ["REPORTED_REPO"]
print("private diagnostic", file=sys.stderr)
print(json.dumps({"repository": repo, "msg": "Package lookup failures", "warnings": ["private package"]}))
print(json.dumps({"repository": repo, "msg": "Dependency extraction complete",
                  "stats": {"total": {"depCount": 8, "fileCount": 3}}}))
message = "DRY-RUN: Would create PR: sensitive title" if "RENOVATE_DRY_RUN" in sys.argv else "PR created"
if os.environ["FAIL"] == "pr":
    message = "Pull request creation error"
print(json.dumps({"repository": repo, "msg": message}))
print(json.dumps({"repository": repo, "msg": "Repository finished", "result": "done"}))
if os.environ["FAIL"] == "yes":
    print("bad credentials, private diagnostic", file=sys.stderr)
    sys.exit(1)
