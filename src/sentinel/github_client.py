"""GitHub REST client over stdlib urllib (zero third-party dependencies).

Every call goes through the policy engine first (tool allow-list, API
budget, kill switch). Responses are treated as untrusted data: PR text is
never executed, never trusted as instruction, and secrets found in it are
reported, never re-posted.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass

from .config import Config
from .policy import Policy


class GitHubError(Exception):
    """A GitHub API call failed (network, auth, rate limit, not found).

    `status` carries the HTTP status when there is one (None for a
    network-level failure). Callers must not retry on it: a GitHub 403
    or 429 is a rate limit and fails the run loudly, by design.
    """

    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


@dataclass
class PullRequest:
    number: int
    title: str
    body: str
    state: str
    author: str
    base_sha: str
    head_sha: str
    head_ref: str
    base_ref: str
    html_url: str
    additions: int
    deletions: int
    changed_files: int
    mergeable: bool | None
    labels: list[str]


@dataclass
class OpenPR:
    """One open PR as the watch loop sees it: identity + head SHA."""

    number: int
    title: str
    head_sha: str
    head_ref: str
    html_url: str
    author: str


@dataclass
class PRFile:
    filename: str
    status: str  # added | removed | modified | renamed
    additions: int
    deletions: int
    patch: str = ""


class GitHubClient:
    def __init__(self, config: Config, policy: Policy):
        self.config = config
        self.policy = policy

    # -- low level ----------------------------------------------------------
    def _request(self, method: str, path: str, payload: dict | None = None,
                 accept: str = "application/vnd.github+json") -> object:
        url = f"{self.config.github_api_base}{path}"
        body = json.dumps(payload).encode() if payload is not None else None
        req = urllib.request.Request(url, data=body, method=method)
        req.add_header("Accept", accept)
        req.add_header("User-Agent", "sentinel-pr-guardian/0.1.0")
        if self.config.github_token:
            req.add_header("Authorization", f"Bearer {self.config.github_token}")
        if body:
            req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                raw = resp.read()
                if accept == "application/vnd.github.diff":
                    return raw.decode("utf-8", errors="replace")
                return json.loads(raw.decode("utf-8")) if raw else {}
        except urllib.error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:500]
            raise GitHubError(f"GitHub {method} {path} -> HTTP {exc.code}: {detail}",
                              status=exc.code) from exc
        except urllib.error.URLError as exc:
            raise GitHubError(f"GitHub {method} {path} unreachable: {exc.reason}") from exc

    def _get(self, path: str) -> object:
        return self._request("GET", path)

    def _post(self, path: str, payload: dict) -> object:
        return self._request("POST", path, payload)

    # -- reads ---------------------------------------------------------------
    def get_pr(self, owner: str, repo: str, number: int) -> PullRequest:
        self.policy.check_tool("github.get_pr")
        raw = self._get(f"/repos/{owner}/{repo}/pulls/{number}")
        assert isinstance(raw, dict)
        return PullRequest(
            number=raw["number"], title=raw.get("title") or "", body=raw.get("body") or "",
            state=raw.get("state") or "", author=(raw.get("user") or {}).get("login") or "",
            base_sha=(raw.get("base") or {}).get("sha") or "",
            head_sha=(raw.get("head") or {}).get("sha") or "",
            head_ref=(raw.get("head") or {}).get("ref") or "",
            base_ref=(raw.get("base") or {}).get("ref") or "",
            html_url=raw.get("html_url") or "",
            additions=int(raw.get("additions") or 0), deletions=int(raw.get("deletions") or 0),
            changed_files=int(raw.get("changed_files") or 0),
            mergeable=raw.get("mergeable"),
            labels=[lb["name"] for lb in raw.get("labels") or []],
        )

    def list_open_prs(self, owner: str, repo: str) -> list[OpenPR]:
        """All open PRs of the repo, oldest first (watch mode polling)."""
        self.policy.check_tool("github.list_prs")
        prs: list[OpenPR] = []
        page = 1
        while True:
            raw = self._get(f"/repos/{owner}/{repo}/pulls?state=open&per_page=100&page={page}")
            assert isinstance(raw, list)
            if not raw:
                break
            for item in raw:
                prs.append(OpenPR(
                    number=int(item["number"]), title=item.get("title") or "",
                    head_sha=(item.get("head") or {}).get("sha") or "",
                    head_ref=(item.get("head") or {}).get("ref") or "",
                    html_url=item.get("html_url") or "",
                    author=(item.get("user") or {}).get("login") or "",
                ))
            if len(raw) < 100:
                break
            page += 1
        prs.sort(key=lambda p: p.number)
        return prs

    def list_files(self, owner: str, repo: str, number: int) -> list[PRFile]:
        self.policy.check_tool("github.list_files")
        files: list[PRFile] = []
        page = 1
        while True:
            raw = self._get(f"/repos/{owner}/{repo}/pulls/{number}/files?per_page=100&page={page}")
            assert isinstance(raw, list)
            if not raw:
                break
            for item in raw:
                files.append(PRFile(
                    filename=item["filename"], status=item.get("status") or "",
                    additions=int(item.get("additions") or 0),
                    deletions=int(item.get("deletions") or 0),
                    patch=item.get("patch") or "",
                ))
            if len(raw) < 100:
                break
            page += 1
        return files

    def get_diff(self, owner: str, repo: str, number: int) -> str:
        self.policy.check_tool("github.get_diff")
        raw = self._request("GET", f"/repos/{owner}/{repo}/pulls/{number}",
                            accept="application/vnd.github.diff")
        assert isinstance(raw, str)
        return raw

    def get_file(self, owner: str, repo: str, path: str, ref: str) -> str:
        self.policy.check_tool("github.get_file")
        raw = self._get(f"/repos/{owner}/{repo}/contents/{path}?ref={ref}")
        assert isinstance(raw, dict)
        import base64
        content = raw.get("content") or ""
        return base64.b64decode(content).decode("utf-8", errors="replace")

    # -- writes (SAFE WRITE tier only) ---------------------------------------
    def post_review(self, owner: str, repo: str, number: int, body: str,
                    comments: list[dict], event: str = "COMMENT") -> dict:
        """Post a PR review. `comments` are {path, line, body} line comments."""
        self.policy.check_tool("github.post_review")
        raw = self._post(f"/repos/{owner}/{repo}/pulls/{number}/reviews", {
            "body": body, "event": event,
            "comments": [{"path": c["path"], "line": c["line"], "body": c["body"]}
                         for c in comments],
        })
        assert isinstance(raw, dict)
        self.policy.review_comments_posted += len(comments)
        return raw

    def add_labels(self, owner: str, repo: str, number: int, labels: list[str]) -> dict:
        self.policy.check_tool("github.add_label")
        raw = self._post(f"/repos/{owner}/{repo}/issues/{number}/labels", {"labels": labels})
        # GitHub answers with a JSON array of the issue's labels, not an object.
        if isinstance(raw, list):
            return {"labels": [lb.get("name") for lb in raw if isinstance(lb, dict)]}
        assert isinstance(raw, dict)
        return raw

    def create_fix_pr(self, owner: str, repo: str, base_ref: str, base_sha: str,
                      branch: str, files: dict[str, str], title: str, body: str) -> dict:
        """Open a fix PR from the agent's own branch. Never touches the author's branch."""
        self.policy.check_tool("github.create_fix_pr")
        self.policy.fix_files_written += len(files)
        self._post(f"/repos/{owner}/{repo}/git/refs", {"ref": f"refs/heads/{branch}", "sha": base_sha})
        for path, content in files.items():
            import base64
            existing = self._get(f"/repos/{owner}/{repo}/contents/{path}?ref={base_ref}")
            sha = existing.get("sha") if isinstance(existing, dict) else None
            payload = {"message": f"sentinel: trivial fix in {path}",
                       "content": base64.b64encode(content.encode()).decode(),
                       "branch": branch}
            if sha:
                payload["sha"] = sha
            self._request("PUT", f"/repos/{owner}/{repo}/contents/{path}", payload)
        raw = self._post(f"/repos/{owner}/{repo}/pulls",
                         {"title": title, "head": branch, "base": base_ref, "body": body})
        assert isinstance(raw, dict)
        return raw
