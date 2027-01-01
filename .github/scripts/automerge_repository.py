"""Opt-in caller-only merger. Never check out or execute a proposed revision."""
import json
import os
from collections import Counter
from pathlib import Path
from urllib.parse import quote

from workflow_pins import pins_only
from merge_dependencies import ApiError, GitHub, REVIEW_HOLDS, SHA, Sweep

EVIDENCE_ERRORS = (ApiError, KeyError, TypeError, AttributeError, ValueError, OSError)
LABELS = {"renovate", "automerge-candidate"}


class ProposalError(Exception):
    """Fixed rejection code safe for aggregate logs."""


class Caller:
    def __init__(self, repo, event, check, dry_run, bot):
        self.repo = repo
        self.branch = repo["default_branch"]
        self.dry_run = dry_run
        self.target = None
        if (repo["id"] != int(os.environ["GITHUB_REPOSITORY_ID"])
                or repo["full_name"] != os.environ["GITHUB_REPOSITORY"]
                or os.environ["GITHUB_REF"] != f"refs/heads/{self.branch}"
                or not check.strip() or type(dry_run) is not bool
                or not repo.get("allow_squash_merge")):
            raise ValueError("invalid caller")
        kind = os.environ["GITHUB_EVENT_NAME"]
        if kind == "workflow_run":
            run = event["workflow_run"]
            self.target = run["head_sha"]
            if (run["event"] != "pull_request" or run["conclusion"] != "success"
                    or run["head_repository"]["id"] != repo["id"]
                    or not run["head_branch"].startswith("renovate/") or not SHA.fullmatch(self.target)):
                raise ValueError("invalid CI event")
        elif kind not in {"workflow_dispatch", "schedule"}:
            raise ValueError("invalid trigger")
        if (bot["type"] != "Bot" or str(bot["id"]) != os.environ["TRUSTED_BOT_ID"]
                or not bot["login"].endswith("[bot]")):
            raise ValueError("invalid automation principal")
        self.bot = bot
        login = bot["login"]
        self.policy = {
            "schema_version": 1, "trusted_renovate_identity": {
                "login": login, "id": bot["node_id"], "is_bot": True,
                "commit_name": login, "commit_email": f"{bot['id']}+{login}@users.noreply.github.com",
                "refresh_committer_name": "GitHub", "refresh_committer_email": "noreply@github.com",
                "web_flow": True,
            },
            "repositories": {repo["full_name"]: {
                "repository_id": repo["id"], "head_repository_id": repo["node_id"],
                "default_branch": self.branch,
                "required_checks": [{"app_slug": "github-actions", "name": check}],
            }},
        }

    def is_bot(self, user):
        return all((user or {}).get(field) == self.bot[field] for field in ("id", "login", "type"))

    def matches(self, pr):
        return (pr["head"]["ref"].startswith("renovate/") and self.is_bot(pr.get("user"))
                and (pr["head"].get("repo") or {}).get("id") == self.repo["id"]
                and pr["base"]["repo"]["id"] == self.repo["id"]
                and (self.target is None or pr["head"]["sha"] == self.target)
                and LABELS <= {label["name"] for label in pr["labels"]})

    def review_required(self, api, pr, commits, files):
        # A different workflow also uses the Actions bot. Require bot-applied
        # classification and never release an earlier review hold by label removal.
        if len(commits) != 1:
            raise ProposalError("multiple_or_missing_commits")
        commit = commits[0]
        if (commit["sha"] != pr["head"]["sha"] or not self.is_bot(commit.get("author")) or (commit.get("committer") or {}).get("id") != 19864447
                or commit["commit"]["verification"]["verified"] is not True
                or len(commit["parents"]) != 1):
            raise ProposalError("unverified_proposal")
        events = api.pages(f"repos/{self.repo['full_name']}/issues/{pr['number']}/events")
        bot_labels = {e["label"]["name"] for e in events if e["event"] == "labeled" and self.is_bot(e["actor"])}
        if not LABELS <= bot_labels:
            raise ProposalError("missing_bot_labels")
        paths = [path for f in files for path in (f["filename"], f.get("previous_filename", ""))]
        if any(path.startswith(".github/workflows/") for path in paths):
            if (self.bot["id"] != 29139614 or not os.getenv("WORKFLOW_PIN_CHECK")
                    or not pins_only(api, self.repo["full_name"], commit["parents"][0]["sha"], pr["head"]["sha"],
                                     files, os.environ["WORKFLOW_PIN_CHECK"])):
                raise ProposalError("workflow_change")
        elif any(path.startswith(".github/") for path in paths):
            return True
        return any(
            e["event"] == "labeled" and e["label"]["name"].casefold() in REVIEW_HOLDS for e in events
        )


def run(api, event):
    name = os.environ["GITHUB_REPOSITORY"]
    repo = api.api(f"repos/{name}")
    bot_id = int(os.environ["TRUSTED_BOT_ID"])
    caller = Caller(repo, event, os.environ["REQUIRED_CHECK"], json.loads(os.environ["DRY_RUN"]),
                    api.api(f"user/{bot_id}"))
    sweep = Sweep(api, caller.policy, None, caller=caller)
    prs = api.pages(f"repos/{name}/pulls?state=open&base={quote(caller.branch, safe='')}")
    ignored = 0
    for pr in prs:
        try:
            if pr["draft"] or not caller.matches(pr):
                if pr["head"]["ref"].startswith("renovate/") and caller.target in (None, pr["head"]["sha"]):
                    ignored += 1
                continue
            sweep.process(name, pr["number"], caller.branch)
        except ProposalError as error:
            sweep.record(name, pr["number"], "blocked", str(error))
        except EVIDENCE_ERRORS:
            if not sweep.merged_sha:
                raise
            # A later rebase request must never swallow a verified build target.
            print("::warning::Remaining rebase requests deferred to the next sweep.")
            break
        if sweep.records and sweep.records[-1]["reason"] == "merge_postcondition_unknown":
            break
    counts = Counter(row["reason"] for row in sweep.records)
    if ignored:
        counts["ignored_proposal"] = ignored
    print(json.dumps(counts, sort_keys=True))
    if sweep.merged_sha:
        with Path(os.environ["GITHUB_OUTPUT"]).open("a") as out:
            print(f"merged-sha={sweep.merged_sha}", file=out)
    return int(any(row["reason"] == "merge_postcondition_unknown" for row in sweep.records))


def main():
    try:
        return run(GitHub(), json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text()))
    except EVIDENCE_ERRORS:
        print("::error::Unable to verify caller, GitHub permissions or merge evidence.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
