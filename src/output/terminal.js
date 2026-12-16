import path from 'node:path';
import chalk from 'chalk';
import { formatReport } from './report.js';

const COLORS = {
  pink: chalk.hex('#f472c8'),
  pinkSoft: chalk.hex('#f9a8d4'),
  cyan: chalk.hex('#7dd3fc'),
  green: chalk.hex('#4ade80'),
  yellow: chalk.hex('#facc15'),
  orange: chalk.hex('#fb923c'),
  red: chalk.hex('#f87171'),
  muted: chalk.hex('#8a95a3'),
  white: chalk.white,
};

const SEVERITY_STYLE = {
  CRITICAL: chalk.bgHex('#dc2626').white.bold,
  HIGH: chalk.bgHex('#c2410c').white.bold,
  MEDIUM: chalk.bgHex('#a16207').white.bold,
  LOW: chalk.bgHex('#334155').white.bold,
};

const STATUS_STYLE = {
  failed: COLORS.red.bold,
  passed: COLORS.green.bold,
  skipped: COLORS.muted.bold,
  inconclusive: COLORS.yellow.bold,
};

const STATUS_RANK = { failed: 0, inconclusive: 1, skipped: 2, passed: 3 };

function safeRelative(targetDir, file) {
  return JSON.stringify(path.relative(targetDir, file)).replace(
    /[\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g,
    char => '\\u' + char.charCodeAt(0).toString(16).padStart(4, '0')
  );
}

function printHeader(report, options) {
  console.log('');
  console.log(
    COLORS.pink('  ██████╗  ') + chalk.bold.white('DELTARQ SCAN') + COLORS.muted('  read-only security review')
  );
  console.log(
    '  ' + COLORS.muted(report.generatedAt) + COLORS.muted('  ·  project: ') + COLORS.white(report.projectType)
  );
  if (options.score) {
    const score = options.score.score;
    const scoreColor = score >= 80 ? COLORS.green : score >= 60 ? COLORS.yellow : COLORS.red;
    console.log(
      '  ' + COLORS.muted('score: ') + scoreColor.bold(score + '/100') +
      COLORS.muted('  ·  grade: ') + scoreColor.bold(options.score.grade + ' (' + options.score.label + ')')
    );
  }
}

function printCoverage(report) {
  const { passed, failed, skipped, inconclusive } = report.coverage;
  console.log('');
  console.log(
    '  ' + COLORS.green('● ' + passed + ' passed') +
    '   ' + COLORS.red('● ' + failed + ' failed') +
    '   ' + COLORS.yellow('● ' + inconclusive + ' inconclusive') +
    '   ' + COLORS.muted('● ' + skipped + ' skipped')
  );
}

function printComparison(comparison) {
  const labels = {
    'no-regression': COLORS.green('No increase in findings'),
    regressed: COLORS.red('New or increased findings'),
    inconclusive: COLORS.yellow('Reduced coverage'),
  };
  console.log('');
  console.log('  ' + chalk.bold.white('Baseline comparison') + '  ' + (labels[comparison.status] ?? comparison.status));
  for (const change of comparison.changes) {
    console.log(
      '    ' + COLORS.pink(change.change.toUpperCase()) + '  ' + COLORS.white(change.checkId) + '  ' +
      COLORS.muted(change.checkName + ' (' + change.baselineCount + ' → ' + change.currentCount + ')')
    );
  }
  if (comparison.reducedCoverage.length) {
    console.log('    ' + COLORS.yellow('Reduced coverage: ') + comparison.reducedCoverage.join(', '));
  }
}

function printFindings(report) {
  if (!report.findings.length) {
    console.log('');
    console.log('  ' + COLORS.green('✓ No security findings in this scan.'));
    return;
  }

  const groups = new Map();
  for (const finding of report.findings) {
    if (!groups.has(finding.checkId)) groups.set(finding.checkId, []);
    groups.get(finding.checkId).push(finding);
  }

  console.log('');
  console.log(chalk.bold.white('  FINDINGS') + COLORS.muted('  (' + report.findings.length + ')'));
  for (const group of groups.values()) {
    const first = group[0];
    const severity = (SEVERITY_STYLE[first.severity] ?? chalk.bold)(` ${first.severity} `);
    const count = group.length > 1 ? COLORS.muted('  × ' + group.length) : '';
    console.log('');
    console.log('  ' + severity + '  ' + COLORS.pinkSoft.bold(first.checkId) + '  ' + chalk.bold.white(first.checkName) + count);

    const resources = [...new Set(group.map(item => item.resource))];
    const shown = resources.length > 6 ? resources.slice(0, 6).concat('+' + (resources.length - 6) + ' more') : resources;
    console.log('    ' + COLORS.muted('Resources    ') + shown.join(', '));
    console.log('    ' + COLORS.muted('Issue        ') + first.explanation);
    console.log('    ' + COLORS.muted('Impact       ') + first.businessImpact);
    console.log('    ' + COLORS.muted('Remediation  ') + COLORS.green(first.remediation));
    console.log('    ' + COLORS.muted('Evidence     ') + first.evidence);
    console.log('    ' + COLORS.muted('Reference    ') + COLORS.cyan(first.documentation));
  }
}

function printCheckResults(report) {
  const groups = new Map();
  for (const check of report.checks) {
    const key = check.checkId + '|' + check.status;
    if (!groups.has(key)) groups.set(key, { checkId: check.checkId, status: check.status, name: check.checkName, evidence: check.evidence, count: 0 });
    groups.get(key).count += 1;
  }

  const rows = [...groups.values()].sort((a, b) => STATUS_RANK[a.status] - STATUS_RANK[b.status]);
  console.log('');
  console.log(chalk.bold.white('  CHECK RESULTS'));
  for (const row of rows) {
    const status = (STATUS_STYLE[row.status] ?? chalk.bold)(row.status.toUpperCase().padEnd(12));
    const count = row.count > 1 ? COLORS.muted('  × ' + row.count) : '';
    console.log('  ' + status + '  ' + COLORS.pinkSoft(row.checkId) + '  ' + COLORS.white(row.name) + count);
    console.log('  ' + ' '.repeat(14) + COLORS.muted(row.evidence));
  }
}

function printLocations(report, checks, targetDir) {
  const allFiles = [...new Set(checks.map(check => check.file).filter(Boolean))];
  const failedFiles = new Set(checks.filter(check => check.status === 'failed' && check.file).map(check => check.file));
  const failedLocations = allFiles
    .map((file, index) => ({ number: index + 1, file }))
    .filter(({ file }) => failedFiles.has(file));
  if (!failedLocations.length) return;

  console.log('');
  console.log(chalk.bold.white('  RESOURCE LOCATIONS') + COLORS.muted('  (failed checks only)'));
  for (const { number, file } of failedLocations) {
    console.log('  ' + COLORS.pink('#' + number) + '  ' + COLORS.white(safeRelative(targetDir, file)));
  }
}

function printFooter(report, options) {
  console.log('');
  if (options.output) {
    console.log('  ' + COLORS.green('✓ Saved report: ') + chalk.bold.white(options.output));
  }
  if (report.checks.length > 60) {
    console.log('  ' + COLORS.yellow('Tip: ') + 'This folder has a lot of files. For a clean demo run: ');
    console.log('  ' + COLORS.cyan('npx deltarq-scan@latest --demo --no-upload'));
  } else if (options.demo) {
    console.log('  ' + COLORS.yellow('Demo files only. ') + 'Next, run the same command on your own project folder:');
    console.log('  ' + COLORS.cyan('npx deltarq-scan@latest ./my-service --output security-review.html'));
  } else {
    console.log('  ' + COLORS.muted('Create a buyer-ready pack: ') + COLORS.cyan('deltarq-scan ./my-service --output security-review.html'));
    console.log('  ' + COLORS.muted('No setup demo:              ') + COLORS.cyan('npx deltarq-scan@latest --demo --no-upload'));
  }
  console.log('');
}

export function printReport(report, checks, targetDir, options = {}) {
  if (options.plain) {
    console.log(formatReport(report).trimEnd());
    return;
  }
  printHeader(report, options);
  printCoverage(report);
  if (report.comparison) printComparison(report.comparison);
  printFindings(report);
  printCheckResults(report);
  printLocations(report, checks, targetDir);
  printFooter(report, options);
}
