# QShield — 100% Offline Post-Quantum Cryptography (PQC) & CycloneDX 1.6 CBOM Scanner

**Air-Gap Safe • Zero Outbound Network Calls • NIST FIPS 203 / 204 / 205 • Chrome Mar 2027 CA Check • CERT-In CIAD-2026-0063 • OASIS SARIF 2.1.0**

QShield is a zero-telemetry static analysis GitHub Action that scans Pull Requests for **quantum-vulnerable cryptography**, **deprecated pre-standard PQC drafts**, **legacy TLS/OpenSSL baselines**, and **X.509 certificate chains impacted by browser distrust deadlines**. Every run executes 100% offline inside your own GitHub Actions runner and generates a schema-validated **CycloneDX 1.6 Cryptographic Bill of Materials (`cbom.json`)**, an **Executive HTML Audit Report (`qshield-audit-report.html`)**, and **OASIS SARIF 2.1.0 (`qshield.sarif`)**.

---

## Table of Contents

1. [60-Second Quickstart (Default Non-Blocking Setup)](#1-60-second-quickstart-default-non-blocking-setup)
2. [What Happens When a Pull Request Opens](#2-what-happens-when-a-pull-request-opens)
3. [How to Customize QShield (`with:` Settings Explained)](#3-how-to-customize-qshield-with-settings-explained)
4. [Ready-to-Paste Complete Workflow Files (All Scenarios)](#4-ready-to-paste-complete-workflow-files-all-scenarios)
5. [Action Inputs & Outputs Reference](#5-action-inputs--outputs-reference)
6. [What QShield Scans & Detects](#6-what-qshield-scans--detects)
7. [Understanding Your Generated Compliance Artifacts](#7-understanding-your-generated-compliance-artifacts)
8. [Security, Privacy & Zero-Network Architecture](#8-security-privacy--zero-network-architecture)
9. [Tier 2 Automated PQC Refactoring & Enterprise Audit Packs](#9-tier-2-automated-pqc-refactoring--enterprise-audit-packs)
10. [License & Regulatory Notice](#10-license--regulatory-notice)

---

## 1. 60-Second Quickstart (Default Non-Blocking Setup)

You do not need to install any local CLI tools, Python packages, or external servers.

1. In your repository, create a new file at **`.github/workflows/qshield.yml`**.
2. Copy and paste this **entire file** as-is and commit it:

```yaml
name: QShield PQC & CBOM Audit

on:
  pull_request:

permissions:
  contents: read

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run QShield Offline PQC Scanner
        uses: YOUR_GITHUB_USERNAME/qshield@v0.2.0

      - name: Upload CycloneDX 1.6 CBOM & Executive HTML Report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: qshield-pqc-compliance-pack
          path: |
            cbom.json
            qshield-audit-report.html
            qshield.sarif
```

### Why `on: pull_request:` Has No Branch List
Leaving `pull_request:` without a `branches:` filter tells GitHub to run QShield automatically on **every Pull Request regardless of target branch**—covering `feature/*` → `develop`, `develop` → `staging`, `release/*`, and `main` out of the box with zero duplicate runs.

---

## 2. What Happens When a Pull Request Opens

Within ~15 seconds of opening or updating a Pull Request, QShield surfaces results in three places:

1. **Inline Code Annotations (`Files changed` tab):** Yellow warning boxes appear directly beneath modified lines containing quantum-vulnerable or broken cryptography, displaying the CERT-In Priority (`P1`–`P4`), Chrome March 2027 CA impact, whether the line is `Tier-2 Auto-Fix Eligible`, and exact NIST migration guidance.
2. **Pull Request Readiness Scorecard (`Checks` summary):** Renders a clean Markdown dashboard showing the repository's **Readiness Grade (`A`–`F`, `0`–`100`)**, Priority-1 and Chrome 2027 blocker counts, top findings table, and SHA-256 CBOM chain-of-custody digest.
3. **Downloadable Compliance Zip (`Artifacts` section):** Attaches `cbom.json`, `qshield-audit-report.html`, and `qshield.sarif` directly to the check run.

By default, QShield runs in **`advisory` mode** (`exit 0`), giving authors and reviewers full visibility without blocking Pull Request merges.

---

## 3. How to Customize QShield (`with:` Settings Explained)

In GitHub Actions, every Action runs with built-in defaults unless you add an optional **`with:`** block indented 2 spaces under `uses:`. Here is how the QShield step looks when all optional settings are shown:

```yaml
      - name: Run QShield Offline PQC Scanner
        uses: YOUR_GITHUB_USERNAME/qshield@v0.2.0
        with:
          target: "."                           # Folder to scan ("." = entire repo)
          policy-mode: "advisory"               # "advisory" | "label-bypass" | "strict"
          bypass-label: "pqc-bypass-approved"   # PR label used when policy-mode is "label-bypass"
          exclude-non-prod: "false"             # "true" skips tests/, mocks/, fixtures/
          cbom-out: "cbom.json"                 # Output filename for CycloneDX 1.6 CBOM
          report-out: "qshield-audit-report.html" # Output filename for HTML Audit Report
          sarif-out: "qshield.sarif"            # Output filename for SARIF ("" to disable)
```

You never have to specify all of these—only include the 1 or 2 settings you want to change from the defaults, or copy any complete workflow file from Section 4 below.

---

## 4. Ready-to-Paste Complete Workflow Files (All Scenarios)

Every block below is a **complete `.github/workflows/qshield.yml` file**. Pick the scenario that matches your team, click **Copy**, and replace `.github/workflows/qshield.yml` in full.

### Scenario A: Explicit Reviewer Sign-Off (`label-bypass` Mode)
Pauses merging (`exit 2`) if Priority-1 PQC or Chrome 2027 blockers exist until an authorized reviewer adds the **`pqc-bypass-approved`** label to the Pull Request in GitHub's right-hand sidebar. Requires zero external servers and records who bypassed the check in GitHub's PR timeline.

```yaml
name: QShield PQC Audit (Reviewer Label Bypass)

on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]

permissions:
  contents: read

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run QShield Offline PQC Scanner
        uses: YOUR_GITHUB_USERNAME/qshield@v0.2.0
        with:
          policy-mode: "label-bypass"
          bypass-label: "pqc-bypass-approved"

      - name: Upload CycloneDX 1.6 CBOM & Executive HTML Report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: qshield-pqc-compliance-pack
          path: |
            cbom.json
            qshield-audit-report.html
            qshield.sarif
```

---

### Scenario B: Hard-Blocking Zero-Regression Gate (`strict` Mode)
Blocks Pull Requests (`exit 2`) whenever production Priority-1 or Chrome March 2027 CA blockers are detected, ignoring test folders (`exclude-non-prod: "true"`). Cannot be bypassed via PR labels.

```yaml
name: QShield PQC Audit (Strict Blocking Gate)

on:
  pull_request:

permissions:
  contents: read

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run QShield Offline PQC Scanner
        uses: YOUR_GITHUB_USERNAME/qshield@v0.2.0
        with:
          policy-mode: "strict"
          exclude-non-prod: "true"

      - name: Upload CycloneDX 1.6 CBOM & Executive HTML Report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: qshield-pqc-compliance-pack
          path: |
            cbom.json
            qshield-audit-report.html
            qshield.sarif
```

---

### Scenario C: Enterprise Multi-Branch Gitflow (`advisory` on `develop`, `label-bypass` on `main`)
Shows non-blocking warnings on daily feature PRs targeting `develop` or `staging`, and automatically enforces `label-bypass` reviewer sign-off when a release PR targets `main`.

```yaml
name: QShield PQC Audit (Enterprise Gitflow)

on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, unlabeled]

permissions:
  contents: read

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run QShield Branch-Aware Policy
        uses: YOUR_GITHUB_USERNAME/qshield@v0.2.0
        with:
          policy-mode: ${{ github.base_ref == 'main' && 'label-bypass' || 'advisory' }}
          exclude-non-prod: "true"

      - name: Upload CycloneDX 1.6 CBOM & Executive HTML Report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: qshield-pqc-compliance-pack
          path: |
            cbom.json
            qshield-audit-report.html
            qshield.sarif
```

---

### Scenario D: GitHub Security Tab Integration (Upload SARIF to Code Scanning)
For public repositories or GitHub Enterprise repositories with **GitHub Code Scanning** enabled, this workflow uploads `qshield.sarif` so findings also populate GitHub's **Security → Code scanning alerts** tab.

```yaml
name: QShield PQC + GitHub Security Tab

on:
  pull_request:

permissions:
  contents: read
  security-events: write
  actions: read

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Run QShield Offline PQC Scanner
        uses: YOUR_GITHUB_USERNAME/qshield@v0.2.0
        with:
          sarif-out: "qshield.sarif"

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: "qshield.sarif"
          category: "qshield-pqc"

      - name: Upload CycloneDX 1.6 CBOM & Executive HTML Report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: qshield-pqc-compliance-pack
          path: |
            cbom.json
            qshield-audit-report.html
            qshield.sarif
```

---

### Scenario E: Monorepo Subfolder + Reading Outputs + Manual "Run Workflow" Button
Demonstrates three advanced features together:
1. `workflow_dispatch:` adds a 1-click **"Run workflow"** button in GitHub's Actions tab for on-demand audits.
2. `target: "services/payments-api"` scans a single microservice inside a monorepo.
3. `id: qshield` gives the scan step an identifier so the next step can read `${{ steps.qshield.outputs.* }}`.

```yaml
name: QShield Monorepo Service Audit

on:
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  pqc-audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Scan Payments Microservice
        id: qshield # Optional: only needed when a step below reads steps.qshield.outputs.*
        uses: YOUR_GITHUB_USERNAME/qshield@v0.2.0
        with:
          target: "services/payments-api"
          exclude-non-prod: "true"
          cbom-out: "payments-cbom.json"
          report-out: "payments-audit-report.html"

      - name: Print Scan Metrics from QShield Outputs
        if: always()
        run: |
          echo "Readiness Grade: steps.qshield.outputs.readiness-grade({{ steps.qshield.outputs.readiness-score }}/100)"
          echo "Priority-1 Findings: ${{ steps.qshield.outputs.p1-count }}"
          echo "Chrome Mar 2027 CA Blockers: ${{ steps.qshield.outputs.chrome-2027-blockers }}"
          echo "CBOM SHA-256 Digest: ${{ steps.qshield.outputs.cbom-sha256 }}"

      - name: Upload Payments Compliance Pack
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: payments-pqc-compliance-pack
          path: |
            payments-cbom.json
            payments-audit-report.html
            qshield.sarif
```

---

## 5. Action Inputs & Outputs Reference

### Inputs

| Input | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `target` | No | `.` | Relative directory path inside the repository to scan (e.g., `.` or `services/auth`). |
| `policy-mode` | No | `advisory` | PR behavior when Priority-1 or Chrome 2027 blockers are found: `advisory` (warn only, exit `0`), `label-bypass` (exit `2` unless `bypass-label` is applied), or `strict` (hard-block, exit `2`). |
| `bypass-label` | No | `pqc-bypass-approved` | Exact PR label name that authorizes a bypass when `policy-mode` is set to `label-bypass`. |
| `exclude-non-prod` | No | `false` | Set to `"true"` to exclude `tests/`, `mocks/`, `fixtures/`, and `examples/` directories from the scan and exported artifacts. |
| `cbom-out` | No | `cbom.json` | Output file path for the ECMA-424 schema-validated CycloneDX 1.6 CBOM JSON. |
| `report-out` | No | `qshield-audit-report.html` | Output file path for the standalone Executive HTML Audit Report. |
| `sarif-out` | No | `qshield.sarif` | Output file path for OASIS SARIF 2.1.0 diagnostics. Pass `""` (empty string) to disable SARIF export. |
| `license-key` | No | `""` | Optional offline `QSL1` (`Ed25519`-signed) key for Enterprise Attestation / Tier-2 capabilities. Not required for Tier-1 scanning. |

### Outputs (Accessed via `id: qshield` → `${{ steps.qshield.outputs.<name> }}`)

| Output | Example Value | Description |
| :--- | :--- | :--- |
| `readiness-grade` | `B` | Letter readiness grade from `A` (quantum-ready) to `F` (immediate P1 blockers). |
| `readiness-score` | `84` | Numeric post-quantum readiness score (`0` to `100`). |
| `p1-count` | `2` | Count of CERT-In Priority-1 immediate findings (public-facing vulnerable or classically broken primitives). |
| `chrome-2027-blockers` | `1` | Count of ECDSA `P-256` (`secp256r1`) Root or Intermediate CA certificates subject to Chrome's March 15, 2027 distrust policy. |
| `cbom-sha256` | `e3b0c44298fc...` | SHA-256 cryptographic digest of `cbom.json` for audit chain-of-custody verification. |

---

## 6. What QShield Scans & Detects

Unlike naive regex scanners that flag algorithm names inside comments or cry wolf on Grover-safe `AES-256`, QShield uses **syntax-aware AST, X.509 ASN.1, and structured config parsers**:

| Surface | Inspected Files | What QShield Detects & Distinguishes |
| :--- | :--- | :--- |
| **Python Source (AST)** | `*.py` | `RSA` key sizes (`<2048` broken vs. `2048` quantum-vulnerable vs. `3072+`), `DSA`, Elliptic Curves (`SECP256R1` / `SECP256K1` vs. CNSA 2.0 interim `SECP384R1`), standalone `X25519` / `Ed25519`, `PyJWT` (`RS256`, `RS384`, `ES256`, `ES256K`), broken hashes (`MD5`, `SHA-1`), and **deprecated pre-standard PQC drafts (`Kyber`, `Dilithium`, `Falcon`, `SPHINCS+`)** vs. standardized **NIST FIPS 203/204/205 (`ML-KEM`, `ML-DSA`, `SLH-DSA`)**. |
| **X.509 Chains & Keys** | `*.pem`, `*.crt`, `*.cer`, `*.der`, `*.key`, `*.p12`, `*.pfx`, `*.jks` | Parses multi-cert PEM bundles and binary DER certificates. Separates **CA certificates** (`BasicConstraints ca=True`, chain position `>= 1`, or self-signed roots) from **Leaf certificates** to pinpoint **Chrome March 15, 2027 ECDSA P-256 CA blockers**. Extracts public-key curve/bit metadata from private keys while immediately discarding private bytes. Flags opaque encrypted PKCS#12/JKS keystores for credentialed review. |
| **Nginx & Ingress TLS** | `nginx.conf`, `*.nginx`, `conf.d/*.conf` | Flags legacy `TLSv1` / `TLSv1.1`, missing `TLSv1.3` (required for hybrid PQC key agreement), and quantum-vulnerable `ssl_ecdh_curve` (`prime256v1` / `secp256r1`) while validating hybrid `X25519MLKEM768` and `secp384r1`. |
| **Container Baselines** | `Dockerfile`, `*.dockerfile`, `Containerfile` | Detects legacy OS/OpenSSL runtime baselines lacking native hybrid PQC provider support. |
| **Supply-Chain Lockfiles** | `requirements.txt`, `pyproject.toml`, `poetry.lock`, `Pipfile.lock` | Flags deprecated or pre-PQC cryptographic libraries (`pycrypto`, outdated `cryptography`, legacy `pyOpenSSL`). |

### Built-In False-Positive Protections
* **Comments & Docstrings Ignored:** Mentioning `SECP256R1()` or `MD5` inside Python docstrings or `#` comments triggers **zero** alerts.
* **Grover-Resilient Symmetric Crypto Respected:** `AES-256-GCM`, `ChaCha20-Poly1305`, `SHA-384`, and `SHA-512` are recognized as quantum-resilient rather than lumped in with Shor-vulnerable asymmetric keys.
* **Non-Production Scope Demotion (`Priority 4`):** Findings inside `tests/`, `mocks/`, `fixtures/`, and `examples/` are automatically demoted to `CERT-In Priority 4` and carry **zero penalty** against your production Readiness Score (`0`–`100`).

---

## 7. Understanding Your Generated Compliance Artifacts

When paired with `actions/upload-artifact@v4`, every Pull Request run produces a downloadable compliance bundle:

1. **`qshield-audit-report.html` (Executive & Auditor Report):**
   * Self-contained HTML file with strict `Content-Security-Policy` (`default-src 'none'`) and zero external fonts, scripts, or tracking pixels.
   * Open in any browser—renders in dark mode on screen and automatically switches to clean high-contrast white/ink styling when exported via **Print → Save as PDF** for CISOs, RBI/SEBI/SOC2/ISO auditors, or architecture review boards.
   * Stamps zero-PII provenance: Repository name, Git Branch, Git Commit SHA, and `cbom.json` SHA-256 digest.
2. **`cbom.json` (ECMA-424 CycloneDX 1.6 CBOM):**
   * Validated offline prior to disk write against the official CycloneDX 1.6, SPDX, and JSF JSON Schemas.
   * Populates `cryptoProperties` (`assetType`, `algorithmProperties`, `certificateProperties`, `oid`, `nistQuantumSecurityLevel`) ready for ingestion into enterprise SBOM/CBOM platforms (Dependency-Track, ServiceNow, GRC tools).
3. **`qshield.sarif` (OASIS SARIF v2.1.0):**
   * Compatible with **GitHub Code Scanning** and Microsoft's **SARIF Viewer** extension in VS Code for click-to-line navigation.

---

## 8. Security, Privacy & Zero-Network Architecture

QShield is engineered for high-security, regulated codebases (FinTech, Banking, Healthcare, Defense, and Enterprise SaaS):

* **Provable Air-Gap Guarantee:** The entire `qshield` Python package contains **zero networking modules** (`socket`, `ssl`, `urllib`, `http`, `requests`, `httpx`). An automated AST test enforces this invariant on every build, making outbound telemetry or source-code exfiltration mathematically impossible.
* **Zero Secret Persistence:** Private keys are parsed strictly in memory to read public parameters (algorithm, curve name, bit length), after which private key objects are deleted and verified absent by an outbound secret-sanitizer guard before any JSON, SARIF, Markdown, or HTML bytes are written.
* **Zero Developer PII:** Chain-of-custody attestation records only repository/target name, branch name, Git Commit SHA, and CBOM SHA-256—never `git config user.name` or developer email addresses (DPDP Act & GDPR friendly).
* **Hardened Against CI Injection (CWE-77):** File paths and messages emitted to GitHub Actions stdout are percent-encoded per GitHub's `actions/toolkit` specification so untrusted repository filenames cannot inject forged workflow commands.

---

## 9. Tier 2 Automated PQC Refactoring & Enterprise Audit Packs

QShield Tier 1 automatically badges refactorable findings in your PR summary and HTML report as **`Tier-2 Auto-Fix Ready`**.

We are rolling out **QShield Tier 2 & Enterprise Compliance**, built for engineering teams migrating at scale:

* **Automated, Sandbox-Verified Refactoring PRs:** AST codemods that upgrade `RSA-2048`, `ECDSA P-256`, standalone `X25519`, and Nginx TLS configs to hybrid **`X25519MLKEM768`**, **`ML-DSA-65`**, and **`P-384`**, paired with dual-client handshake regression verification before opening a PR.
* **Organization-Wide Multi-Repo CBOM Rollups:** Consolidated executive compliance packs mapped to **CERT-In `CIAD-2026-0063`**, **NIST IR 8547**, **CNSA 2.0**, and financial-sector regulatory audits.

**[Join the QShield Tier 2 Early-Access & Enterprise Waitlist →](https://qshield-self.vercel.app/)**

---

## 10. License & Regulatory Notice

Licensed under the **Apache License, Version 2.0** (see [`LICENSE`](./LICENSE)).

> **Legal Disclaimer:** QShield is provided `"AS-IS"` as an automated technical readiness and CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) engineering utility aligned with NIST IR 8547 and CERT-In Advisory `CIAD-2026-0063`. It does not constitute legal advice or a statutory audit sign-off by a CERT-In empanelled human auditing organization.


