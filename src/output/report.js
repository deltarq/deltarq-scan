import { getRule, SEVERITY_ORDER } from '../rules/index.js';

const OBSERVATIONS = {
  'no-input': 'No supported input was found.',
  unreadable: 'The input could not be read or parsed within the scanner limits.',
  'iam-wildcard': 'One Allow statement contains both Action "*" and Resource "*" with no Condition.',
  'iam-unresolved': 'A policy uses conditions, unsupported statement fields, or unresolved values.',
  'iam-no-wildcard': 'No matching unconditional wildcard statement was observed.',
  'aws-opt-in': 'Live AWS checks require an explicit account, profile, and region.',
  'aws-cli-missing': 'AWS CLI v2 was unavailable on PATH.',
  'aws-account-mismatch': 'The profile resolved to a different account. The IAM request was skipped.',
  'aws-timeout': 'An AWS CLI request exceeded its timeout.',
  'aws-denied': 'AWS denied the request. Verify the role policy and organization restrictions.',
  'aws-auth': 'AWS credentials or the profile were unavailable or expired.',
  'aws-request-failed': 'The AWS CLI could not complete the request.',
  'aws-response': 'AWS did not return enough recognized information to evaluate this check.',
  'aws-mfa-enabled': 'IAM reported AccountMFAEnabled = 1.',
  'aws-mfa-disabled': 'IAM reported AccountMFAEnabled = 0 and AccountPasswordPresent = 1.',
  'aws-no-root-password': 'IAM reported that no root password was present.',
  'secret-aws': 'Values in the file matched the expected format of an AWS access-key pair.',
  'secret-stripe': 'A value in the file matched a Stripe live secret-key pattern.',
  'secret-slack': 'A value in the file matched a Slack token pattern.',
  'secret-github': 'A value in the file matched a GitHub token pattern.',
  'secret-no-match': 'No supported credential pattern matched this file.',
  'postgres-tls-disabled': 'The PostgreSQL configuration explicitly declares sslmode=disable.',
  'postgres-tls-required': 'The configuration declares a PostgreSQL mode that requires TLS.',
  'postgres-unknown': 'The inspected values do not establish the configured TLS requirement.',
  'docker-root': 'The final Docker build stage explicitly selects root or UID 0.',
  'docker-nonroot': 'The final Docker build stage explicitly selects a nonzero numeric UID.',
  'docker-user-unknown': 'The final UID depends on a named user, base image, or unsupported syntax.',
  'compose-all-interfaces': 'A common database port is published with a wildcard host IP or with no host IP, which normally binds all interfaces.',
  'compose-no-match': 'No matching database port publication was observed.',
  'compose-unknown': 'A port mapping or service network requires manual review.',
  'lock-missing': 'The root package manifest has no recognized sibling lockfile.',
  'lock-present': 'A recognized sibling lockfile exists.',
  'workflow-review': 'The workflow uses pull_request_target. Review checkout, inputs, permissions, and secrets together.',
  'workflow-no-trigger': 'The parsed workflow does not use pull_request_target.',
  'logging-review': 'Source files alone cannot establish runtime audit-log coverage or retention.',
  'pool-review': 'A database connection hint was detected. The effective pool limit requires runtime or driver review.',
  'no-git': 'The selected directory is not a Git repository root.',
  'git-unavailable': 'The local Git query failed or exceeded its timeout.',
  'git-ignore-missing': 'git check-ignore did not match the root .env path.',
  'git-ignore-present': 'The root .env path is covered by the effective Git ignore rules.',
  'git-env-tracked': 'A .env path appears in the Git index or reachable local history.',
  'git-env-absent': 'No exact .env path was found in the index or inspected local history.',
  'scan-error': 'The scanner could not complete this check.',
};

export function buildReport(checks, projectType) {
  const aliases = new Map();
  const coverage = { passed: 0, failed: 0, skipped: 0, inconclusive: 0 };
  const results = checks.map(check => {
    coverage[check.status] += 1;
    const rule = getRule(check.rule);
    let resource = check.resource ?? 'Scan scope';
    if (check.file) {
      if (!aliases.has(check.file)) aliases.set(check.file, aliases.size + 1);
      resource += ' #' + aliases.get(check.file);
    }
    return {
      checkId: rule.id,
      checkName: rule.name,
      resource,
      status: check.status,
      evidence: OBSERVATIONS[check.observation],
    };
  });
  const findings = results.filter(result => result.status === 'failed').map(result => {
    const rule = getRule(result.checkId);
    return {
      ...result,
      severity: rule.severity,
      explanation: rule.description,
      businessImpact: rule.impact,
      remediation: rule.remediation,
      documentation: rule.sopLink,
    };
  }).sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  return { schemaVersion: 1, generatedAt: new Date().toISOString(), projectType, coverage, findings, checks: results };
}

export function formatReport(report) {
  const lines = ['DELTARQ Scan', report.generatedAt, '',
    'Project type  ' + report.projectType,
    'Coverage  ' + Object.entries(report.coverage).map(([status, count]) => count + ' ' + status).join(', '),
    'Resource numbers are specific to this run. Use the terminal output to locate local files.', ''];
  if (report.comparison) {
    const { status, changes, reducedCoverage } = report.comparison;
    const labels = {
      'no-regression': 'No increase in findings',
      regressed: 'New or increased findings',
      inconclusive: 'Reduced coverage',
    };
    lines.push('Baseline comparison  ' + labels[status]);
    for (const change of changes) {
      lines.push('  ' + change.change.toUpperCase() + '  ' + change.checkId + '  ' + change.checkName +
        '  (' + change.baselineCount + ' → ' + change.currentCount + ')');
    }
    if (reducedCoverage.length) lines.push('  Reduced coverage  ' + reducedCoverage.join(', '));
    lines.push('');
  }
  lines.push('Findings (' + report.findings.length + ')', '');
  for (const finding of report.findings) {
    lines.push(finding.severity + '  ' + finding.checkId + '  ' + finding.checkName,
      '  Resource  ' + finding.resource,
      '  Issue  ' + finding.explanation,
      '  Impact  ' + finding.businessImpact,
      '  Remediation  ' + finding.remediation,
      '  Evidence  ' + finding.evidence,
      '  Reference  ' + finding.documentation, '');
  }
  lines.push('Check results', '');
  for (const check of report.checks) {
    lines.push(check.status.toUpperCase() + '  ' + check.checkId + '  ' + check.checkName + '  ' + check.resource,
      '  ' + check.evidence);
  }
  return lines.join('\n') + '\n';
}
