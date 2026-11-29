#!/usr/bin/env python3
"""Push Hodda-Project to GeltraxGT/Gmail-Dectection via the GitHub API.

Why not plain `git push`: the GeltraxGT token is a surrogate that the
egress layer only swaps for api.github.com, not github.com, so
git-over-HTTPS auth fails and the SSH key belongs to Geltrax69, which
has no push access to this GT repo (verified: Geltrax69 permissions
are pull-only here; the GT token has push: true).

What it does: replays the local commits onto remote main, in order,
through the Git Data API (blobs -> tree -> commit -> ref), so the
feature-wise history is preserved. Remote SHAs differ from local
SHAs (GitHub normalises commit dates to UTC), but trees, messages
and order are identical. Handles an empty remote (no main ref yet)
by creating the ref on the first commit.

Usage: python3 scripts/push-to-github.py
"""
import base64
import subprocess
import sys

sys.path.insert(0, "/home/hatch/workspace/custom-connectors/custom.github-geltraxgt/bin")
from backfill import api

OWNER = "GeltraxGT"
REPO = "Gmail-Dectection"
SRC = "/home/hatch/workspace/Hodda-Project"
AUTHOR = {"name": "Geltrax69", "email": "144154602+Geltrax69@users.noreply.github.com"}


def git(*args, text=True):
    return subprocess.check_output(["git", "-C", SRC, *args], text=text)


def push_blob(path, commit):
    content = subprocess.check_output(["git", "-C", SRC, "show", f"{commit}:{path}"])
    try:
        text = content.decode("utf-8")
        blob = api("POST", f"/repos/{OWNER}/{REPO}/git/blobs",
                   {"content": text, "encoding": "utf-8"})
    except UnicodeDecodeError:
        blob = api("POST", f"/repos/{OWNER}/{REPO}/git/blobs",
                   {"content": base64.b64encode(content).decode(), "encoding": "base64"})
    return blob["sha"]


def main():
    commits = git("rev-list", "--reverse", "main").strip().splitlines()
    try:
        remote_head = api("GET", f"/repos/{OWNER}/{REPO}/git/ref/heads/main")["object"]["sha"]
        print(f"remote main: {remote_head[:7]}")
        # Skip local commits already replayed: remote SHAs differ
        # (dates normalised) but tree SHAs are identical.
        remote_trees = set()
        for c in api("GET", f"/repos/{OWNER}/{REPO}/commits?per_page=100"):
            remote_trees.add(c["commit"]["tree"]["sha"])
        commits = [c for c in commits
                   if git("rev-parse", f"{c}^{{tree}}").strip() not in remote_trees]
        print(f"{len(commits)} local commits to replay")
    except RuntimeError as e:
        if "HTTP 404" not in str(e) and "HTTP 409" not in str(e):
            raise
        # Empty repo: the Git Data API refuses blobs until a commit
        # exists, so seed main with one file via the Contents API,
        # then replay the local commits on top of that seed.
        with open(f"{SRC}/hodda.md", "rb") as f:
            seed = api("PUT", f"/repos/{OWNER}/{REPO}/contents/hodda.md", {
                "message": "docs: seed hodda.md spec (empty-repo bootstrap)",
                "content": base64.b64encode(f.read()).decode(),
                "branch": "main", "author": AUTHOR, "committer": AUTHOR})
        remote_head = seed["commit"]["sha"]
        print(f"remote main: seeded {remote_head[:7]}")

    prev = remote_head
    for i, commit in enumerate(commits, 1):
        message = git("log", "-1", "--format=%B", commit)
        entries = []
        for line in git("ls-tree", "-r", commit).strip().splitlines():
            meta, path = line.split("\t", 1)
            mode, _type, _sha = meta.split()
            entries.append({
                "path": path, "mode": mode, "type": "blob",
                "sha": push_blob(path, commit),
            })
        tree = api("POST", f"/repos/{OWNER}/{REPO}/git/trees", {"tree": entries})
        payload = {"message": message, "tree": tree["sha"],
                   "author": AUTHOR, "committer": AUTHOR}
        if prev:
            payload["parents"] = [prev]
        new_commit = api("POST", f"/repos/{OWNER}/{REPO}/git/commits", payload)
        if prev:
            api("PATCH", f"/repos/{OWNER}/{REPO}/git/refs/heads/main",
                {"sha": new_commit["sha"], "force": False})
        else:
            api("POST", f"/repos/{OWNER}/{REPO}/git/refs",
                {"ref": "refs/heads/main", "sha": new_commit["sha"]})
        prev = new_commit["sha"]
        print(f"[{i}/{len(commits)}] {prev[:7]} {message.splitlines()[0]}")
    print(f"pushed: {prev}")
    print(f"https://github.com/{OWNER}/{REPO}/commit/{prev}")


if __name__ == "__main__":
    main()
