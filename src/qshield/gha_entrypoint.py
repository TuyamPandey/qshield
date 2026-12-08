from __future__ import annotations

import os
from collections.abc import Mapping
from typing import NoReturn


def _get_action_input(
    env: Mapping[str, str],
    hyphen_name: str,
    default: str = "",
    *,
    allow_empty: bool = False,
) -> str:
    """Read a GitHub Actions INPUT_* variable safely (handles hyphens and underscores)."""
    upper_hyphen = f"INPUT_{hyphen_name.upper()}"
    upper_under = upper_hyphen.replace("-", "_")

    for key in (upper_hyphen, upper_under):
        if key in env:
            val = env[key].strip()
            if val or allow_empty:
                return val
    return default


def build_cli_args(env: Mapping[str, str]) -> list[str]:
    """Translate GitHub Actions INPUT_* env vars into a safe qshield argv list."""
    target = _get_action_input(env, "target", ".")
    cbom_out = _get_action_input(env, "cbom-out", "cbom.json")
    report_out = _get_action_input(env, "report-out", "qshield-audit-report.html")
    sarif_out = _get_action_input(env, "sarif-out", "qshield.sarif", allow_empty=True)
    policy_mode = _get_action_input(env, "policy-mode", "advisory")
    bypass_label = _get_action_input(env, "bypass-label", "pqc-bypass-approved")
    exclude_non_prod = _get_action_input(env, "exclude-non-prod", "false").lower()
    waitlist_url = _get_action_input(env, "waitlist-url", "")

    argv: list[str] = [
        "scan",
        target,
        "--github-actions",
        "--cbom-out",
        cbom_out,
        "--report-out",
        report_out,
        "--policy-mode",
        policy_mode,
        "--bypass-label",
        bypass_label,
    ]

    if sarif_out:
        argv.extend(["--sarif-out", sarif_out])
    if exclude_non_prod == "true":
        argv.append("--exclude-non-prod")
    if waitlist_url:
        argv.extend(["--waitlist-url", waitlist_url])

    return argv


def main() -> NoReturn:
    license_key = _get_action_input(os.environ, "license-key", "")
    if license_key:
        os.environ["QSHIELD_LICENSE_KEY"] = license_key

    argv = build_cli_args(os.environ)
    os.execvp("qshield", ["qshield", *argv])


if __name__ == "__main__":
    main()
    