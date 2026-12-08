#!/bin/sh
set -eu

SCAN_TARGET="${INPUT_TARGET:-.}"
CBOM_OUT="${INPUT_CBOM_OUT:-cbom.json}"
REPORT_OUT="${INPUT_REPORT_OUT:-qshield-audit-report.html}"
SARIF_OUT="${INPUT_SARIF_OUT:-qshield.sarif}"
POLICY_MODE="${INPUT_POLICY_MODE:-advisory}"
BYPASS_LABEL="${INPUT_BYPASS_LABEL:-pqc-bypass-approved}"
EXCLUDE_NON_PROD="${INPUT_EXCLUDE_NON_PROD:-false}"
WAITLIST_URL="${INPUT_WAITLIST_URL:-}"
LICENSE_KEY="${INPUT_LICENSE_KEY:-}"

set -- scan "$SCAN_TARGET" \
  --github-actions \
  --cbom-out "$CBOM_OUT" \
  --report-out "$REPORT_OUT" \
  --policy-mode "$POLICY_MODE" \
  --bypass-label "$BYPASS_LABEL"

if [ -n "$SARIF_OUT" ]; then
  set -- "$@" --sarif-out "$SARIF_OUT"
fi

if [ "$EXCLUDE_NON_PROD" = "true" ]; then
  set -- "$@" --exclude-non-prod
fi

if [ -n "$WAITLIST_URL" ]; then
  set -- "$@" --waitlist-url "$WAITLIST_URL"
fi

if [ -n "$LICENSE_KEY" ]; then
  export QSHIELD_LICENSE_KEY="$LICENSE_KEY"
fi

exec qshield "$@"
