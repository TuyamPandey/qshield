from __future__ import annotations

import hashlib
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

_GIT_HEX_SHA_RE = re.compile(r"^[0-9a-f]{7,40}$")
_SAFE_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,120}$")

_TIER2_AUTOFIX_EXACT_RULES: frozenset[str] = frozenset(
    {
        "QS-ECC-P256",
        "QS-RSA-2048",
        "QS-RSA-UNDER2048",
        "QS-X25519-STANDALONE",
        "QS-ED25519-STANDALONE",
        "QS-JWT-RS256",
        "QS-JWT-RS384",
        "QS-JWT-ES256",
        "QS-JWT-ES256K",
        "QS-NGINX-WEAK-CURVE",
        "QS-NGINX-NO-TLS13",
        "QS-NGINX-LEGACY-TLS",
        "QS-HASH-SHA1",
        "QS-HASH-MD5",
    }
)


@dataclass(frozen=True)
class AuditAttestation:
    target_name: str
    git_commit_sha: str
    git_branch: str
    cbom_sha256: str
    licensed_org: str
    license_tier: str
    is_enterprise_attested: bool
    tier2_autofix_candidates: int


def is_tier2_autofix_eligible(rule_id: str) -> bool:
    """Return True if a rule can be refactored by QShield Tier-2 verified codemods."""
    return rule_id in _TIER2_AUTOFIX_EXACT_RULES or rule_id.startswith("QS-PQC-DRAFT-")


def _run_git_safe(repo_dir: Path, args: list[str]) -> str | None:
    """Read non-PII Git revision metadata safely, even inside Docker UID-0 containers."""
    safe_dir_cfg = f"safe.directory={repo_dir.as_posix()}"
    try:
        proc = subprocess.run(
            ["git", "-c", safe_dir_cfg, *args],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None

    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def build_audit_attestation(
    repo_root: Path,
    serialized_cbom: str,
    licensed_org: str,
    license_tier: str,
    is_paid_tier: bool,
    autofix_count: int = 0,
) -> AuditAttestation:
    """Create immutable chain-of-custody metadata without collecting developer PII."""
    env_repo = os.environ.get("GITHUB_REPOSITORY", "").strip()
    target_name = env_repo if (env_repo and _SAFE_REF_RE.match(env_repo)) else repo_root.name

    env_sha = os.environ.get("GITHUB_SHA", "").strip()
    raw_sha = env_sha if _GIT_HEX_SHA_RE.match(env_sha) else _run_git_safe(
        repo_root, ["rev-parse", "HEAD"]
    )
    commit_sha = raw_sha if (raw_sha and _GIT_HEX_SHA_RE.match(raw_sha)) else "non-git-target"

    env_ref = os.environ.get("GITHUB_HEAD_REF") or os.environ.get("GITHUB_REF_NAME") or ""
    env_ref = env_ref.strip()
    raw_branch = env_ref if (env_ref and _SAFE_REF_RE.match(env_ref)) else _run_git_safe(
        repo_root, ["rev-parse", "--abbrev-ref", "HEAD"]
    )
    branch = raw_branch if (raw_branch and _SAFE_REF_RE.match(raw_branch)) else "detached-or-na"

    cbom_digest = hashlib.sha256(serialized_cbom.encode("utf-8")).hexdigest()

    return AuditAttestation(
        target_name=target_name,
        git_commit_sha=commit_sha,
        git_branch=branch,
        cbom_sha256=cbom_digest,
        licensed_org=licensed_org,
        license_tier=license_tier,
        is_enterprise_attested=is_paid_tier,
        tier2_autofix_candidates=autofix_count,
    )
