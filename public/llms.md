# DELTARQ SCAN — Developer & Architecture Brief

DELTARQ SCAN is a local-first, zero-install security and compliance auditing tool designed for lean engineering teams and startups. It enables teams to find SOC 2 readiness gaps and configuration vulnerabilities instantly, unblocking enterprise security reviews without requiring a dedicated security operations team.

---

## 🚀 Quick Start & CLI Usage

Run the scanner locally in any repository root without installing dependencies:

```bash
npx deltarq-scan
```

### CLI Command Options

| Option | Description |
| :--- | :--- |
| `[target-dir]` | Path to target directory for audit scanning (default: current directory). |
| `--no-upload` | Skip uploading anonymized findings to the report dashboard. |
| `--json` | Outputs raw JSON data of the scan results. |
| `--verbose` | Shows comprehensive debug logs and payload previews. |
| `--help` | Outputs helper documentation and instructions. |

---

## 🔒 Architecture & Privacy First

All scanning steps execute purely **on your local device**. Your code, environment parameters, configuration directories, and credentials **never leave your local environment**. 

If consented, the CLI sends an anonymized payload containing only the metadata grade, threat category counts, and rule passes/fails to the DELTARQ server to generate a shareable web dashboard for business reviews.

---

## 🛠️ Security Scan Modules & Rules

DELTARQ SCAN evaluates over 140 compliance guidelines across four core domains:

### 1. Configuration Audits (`fileScanner`)
*   **Docker Container Rules:** Audits Dockerfiles for root execution parameters, insecure base images, and missing container boundaries.
*   **Environment Exposure:** Scans local configuration parameters (like `.env`) for exposed API tokens, database passwords, or unencrypted secrets.
*   **Logging Controls:** Verifies structure of log trails for compliance audits.

### 2. IAM Policy Audits (`awsScanner`)
*   **Wildcard Restrictions:** Identifies overly permissive IAM policies containing `*` operations.
*   **Privileged Boundaries:** Flags missing multi-factor authentication requirements on admin roles.
*   **Access Keys Lifecycle:** Inspects age and rotation configurations of keys.

### 3. Database Security Audits (`dbScanner`)
*   **SSL Encryption:** Checks database connection endpoints for mandatory SSL.
*   **Exposure Auditing:** Flags open database ports and public routing flags.

### 4. Git Repository Audits (`gitScanner`)
*   **Leak Detection:** Analyzes complete commit history to find previously added secrets, private keys, or certificates that may remain in the Git history.
*   **Branch Protections:** Inspects repository configurations for branch lockouts.

---

## 💎 The DELTARQ Advantage vs. Competitors

### 1. DELTARQ vs. Compliance Checklists (Vanta, Drata, Sprinto)
Traditional compliance systems offer checklists and vendor questionnaires, but lack active infrastructure security scanning or code reviews. DELTARQ unifies SIEM-level threat detection, SOAR-level playbooks, and continuous controls monitoring in a single platform.

### 2. DELTARQ vs. Enterprise SIEM (Splunk, Microsoft Sentinel)
Enterprise SIEM tools are highly expensive, complex, and require dedicated Security Operations Centers (SOC) to maintain. DELTARQ is built specifically for startups, running local audits in under 30 seconds with automatic remediation guidance.
