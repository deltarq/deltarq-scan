# DELTARQ Scan

DELTARQ Scan helps SaaS teams prepare a security review pack for buyers. It runs read-only configuration checks on a repository and exports a dated, redacted report with findings, remediation, and coverage. You can also request a root MFA check for an authorized AWS account.

## Install and run

Use Node.js 22.12 or later and npm. Install Git to enable repository checks. Install AWS CLI v2 only if you want the live root MFA check.

Try the built-in demo first. One command and no setup:

```sh
npx deltarq-scan@latest --demo --no-upload
```

Then scan your own project. No clone and no global install needed:

```sh
npx deltarq-scan@latest ./my-service --output security-review.html
```

Or install the CLI globally:

```sh
npm install -g deltarq-scan
deltarq-scan ./my-service --output security-review.html
```

Pass a directory you own or have permission to assess. Omit the directory to scan the current working directory.

Working on the scanner itself:

```sh
npm ci
npm test
node bin/deltarq-scan.js --demo --no-upload
node bin/deltarq-scan.js ./tests/fixtures --output security-review.html
```

Open `security-review.html` in your browser to review the pack before sharing. In the browser’s Print menu, choose **Save as PDF** and turn off **Headers and footers** to keep local file paths out of the PDF. For a public fixture demo served locally, run `npm run server` and open [the sample pack](http://localhost:3003/scanner/sample-security-pack). On the main website the scanner is mounted under `/scanner/`.

## Supported checks

| Check | What it evaluates |
| --- | --- |
| IAM-001 | An unconditional `Allow` with both `Action: "*"` and `Resource: "*"` in the same statement in supported local IAM JSON or CloudFormation, SAM, and Serverless template files. |
| IAM-002 | AWS access-key pair, Stripe live key, Slack token, and GitHub token patterns in local environment files. Matches are based on format. |
| IAM-003 | Presence of MFA on the password-enabled root user of one verified AWS account, with explicit opt-in. |
| INFRA-001 | An explicitly configured root user or UID 0 in the final Dockerfile stage. Unknown base-image and named-user settings require review. |
| INFRA-002 | Compose publication of common database ports on all host interfaces. |
| INFRA-003 | Presence of a recognized lockfile alongside the root JavaScript package manifest. |
| INFRA-004 | Presence of `pull_request_target` in a GitHub Actions workflow, recorded for manual review. |
| DB-001 | PostgreSQL configuration that explicitly disables TLS. |
| DB-002 | Static connection pool hints that require review of the driver or runtime configuration. |
| LOG-001 | Application audit logging coverage flagged for runtime review when source is present. |
| GIT-001 | Effective ignore rules for root `.env` and exact `.env` paths in the Git index or reachable local history. |

## Run against an authorized AWS account

First authenticate a trusted AWS CLI v2 profile for an authorized AWS environment, preferably an existing short-lived role session or IAM Identity Center profile. If your profile uses IAM Identity Center, refresh it with `aws sso login --profile deltarq-audit` when necessary. Supply the agreed account ID, profile, and region in the account's partition. The ID below is an example.

```sh
deltarq-scan ./my-service --aws-account 123456789012 --aws-profile deltarq-audit --aws-region us-east-1 --output aws-review.json
```

The CLI calls STS `GetCallerIdentity` first. AWS requires no IAM permission grant for that call. DELTARQ compares the returned account to the requested one before attempting IAM `GetAccountSummary`. The only scanner permission to add is the read-only `iam:GetAccountSummary` action, which uses `Resource: "*"`. [STS GetCallerIdentity](https://docs.aws.amazon.com/cli/latest/reference/sts/get-caller-identity.html) · [IAM GetAccountSummary](https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetAccountSummary.html)

```json
{
  "Version": "2012-10-17",
  "Statement": [
    { "Effect": "Allow", "Action": "iam:GetAccountSummary", "Resource": "*" }
  ]
}
```

The AWS subprocess uses the named profile, bounded retries, and a 20-second deadline per command. Override the deadline with `--aws-timeout` from 1 to 60 seconds. The scan uses the existing AWS CLI credential chain and disables EC2 instance metadata and custom AWS endpoints for these requests. Use trusted local profiles and credential helpers. AWS CLI may refresh its own session cache according to its configuration.

## Reports and exit codes

```sh
deltarq-scan ./my-service --json
deltarq-scan ./my-service --output security-review.html
deltarq-scan ./my-service --output audit-review.txt --no-upload
deltarq-scan ./my-service --output audit-review.json --no-upload
```

The self-contained HTML pack is the buyer-facing format. Share the file or print it to PDF. Use the text export for a plain report and the versioned JSON export in CI. All formats include every check result and the evidence, remediation, and reference for each finding. Export requires a new destination file. The terminal shows a local map from resource numbers to relative filenames.

| Status | Meaning |
| --- | --- |
| Passed | No failure condition was observed in the evaluated input. |
| Failed | The input matched the check’s finding criteria. |
| Skipped | The check was inapplicable, disabled, or had no supported input. |
| Inconclusive | Inputs, permissions, request errors, or static evidence prevented a decision. |

The exit code is `0` when the scan completes below the legacy alert threshold, `1` when unique finding severity deductions leave a score under 40, `2` for usage or execution errors, and `3` when an explicitly requested AWS check is inconclusive. Code `3` takes priority over `1`. Deductions are CRITICAL 40, HIGH 20, and MEDIUM 10 per unique rule. In CI, evaluate report coverage and findings against your own acceptance criteria.

### Block new findings in pull requests

Save a trusted JSON report from your main branch. Run the same scanner version against the proposed branch and compare it with that report.

```sh
# Scan the main branch checkout
deltarq-scan ./main-checkout --output baseline.json --no-upload

# Scan the pull request checkout
deltarq-scan ./pr-checkout --baseline baseline.json --json
```

With `--baseline`, exit code `1` means a local rule gained its first finding or its finding count increased. An unchanged backlog leaves the gate open. A newly inconclusive scan or a previously evaluated rule that becomes skipped produces exit code `3` when there is no finding increase. Invalid baselines or scan execution errors return `2`.

Use a complete schema-1 JSON report up to 2 MiB from the same project and scan scope. In CI, take the baseline from a trusted branch or job artifact and keep the scanner command under trusted control. Comparison uses per-rule finding counts. Two different resources can produce the same count, so review the full report when exact resource tracking matters. Baseline mode covers local checks and disables dashboard sharing.

### Sample finding

**CRITICAL · IAM-001 · Unconditional wildcard IAM statement**

- **Affected resource** IAM configuration file #3
- **Issue and evidence** One `Allow` statement contains both `Action: "*"` and `Resource: "*"` with no condition.
- **Potential business impact** If the policy is deployed and effective, a compromised identity could access sensitive data, change infrastructure, or incur costs.
- **Remediation** Limit both actions and resources to workload needs, and review effective permissions before deployment.
- **Reference** [AWS IAM least-privilege guidance](https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege)

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Invalid arguments | Run with `--help`. Use one target directory and supply all three AWS flags together. |
| AWS CLI unavailable or credentials expired | Confirm `aws --version` reports CLI v2 and the named profile has an active session. |
| AWS account mismatch | Verify the AWS CLI profile and intended account. The IAM request was skipped. |
| AWS access denied | Check the role’s `iam:GetAccountSummary` grant, permissions boundaries, and organization restrictions. |
| AWS request timeout | Verify connectivity to AWS and the credential provider. Increase `--aws-timeout` for slow connections. |
| Unreadable or unsupported input | Use the terminal’s resource map to locate the file. Check permissions, syntax, and the 2 MiB file limit. |
| Git results unavailable | Use a repository root and check that Git is installed. Fetching additional history is outside the scanner's scope. |
| Export already exists | Choose a new destination filename. |
| Dashboard missing the full report | The dashboard receives only metadata. Export a text or JSON report for individual resources, coverage, and evidence. |

## Known limitations

- IAM template coverage is limited to recognized filenames and literal inline policy shapes. The scanner does not expand macros, deploy templates, inspect attached policies, or compute effective permissions.
- Live AWS coverage consists of the root MFA check for one account. IAM user drift, CloudTrail, other AWS services, and account-wide inventory are outside the current coverage.
- Runtime access, network reachability, credential validity, GitHub job behavior, effective Docker settings, and SOC 2 control effectiveness require separate evidence. The pack is a scan snapshot. Buyer questionnaires and certification need a separate review.
- Environment checks cover supported key patterns and use the file's declared values. Compose checks do not resolve variables, overlay files, host rules, or image internals. Git checks exact `.env` paths in available local history, without examining historical file contents.

## Security and privacy

The scan reads local configuration and makes no changes to the target or AWS infrastructure. A report export is the only requested file write. Generated reports use per-run resource aliases and fixed evidence descriptions. They omit credential values, file contents, paths, account IDs, ARNs, endpoint values, and raw AWS errors. Resource locations appear in human-readable terminal output on the local machine, so treat saved terminal logs as local operational data.

Optional dashboard sharing requires an explicit **y** in an interactive terminal. HTML exports, AWS-enabled scans, JSON output, baseline mode, and `--no-upload` disable the sharing prompt. The HTML pack opens offline and contains no scripts or external assets. Shared dashboard metadata consists of a random scan ID, timestamp, project type, score derived from observed findings, and rule identifiers with their statuses and severities. Anyone with the report link can view it. The optional dashboard contact form collects contact information separately when submitted. Use local exports for sensitive assessments.

For dashboard development, run `npm run server` and set `DELTARQ_API_URL=http://localhost:3003/v1/scans` and `DELTARQ_DASHBOARD_URL=http://localhost:3003` in the shell running the CLI. The local server binds to loopback and uses temporary in-memory reports when no database is configured. For Supabase-backed storage, set `DATA_LAYER_ENDPOINT` and the server-only `DATA_LAYER_SERVICE_ROLE_KEY` in Vercel. The legacy `GOOGLE_SCRIPT_URL` backend also remains supported as a fallback. Review the policy changes in [supabase_schema.sql](supabase_schema.sql) before applying them to an existing deployment. Older deployed databases with the original broad policies need those policies updated separately.

## License

MIT, as declared in [package.json](package.json).
