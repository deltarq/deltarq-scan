import { getAllRules, getRule } from '../rules/index.js';
import { readFileSafe } from '../utils/fileUtils.js';

const STATUSES = ['passed', 'failed', 'skipped', 'inconclusive'];
const RULES = getAllRules();
const EMPTY_COUNTS = { passed: 0, failed: 0, skipped: 0, inconclusive: 0 };

function summarize(checks) {
  const totals = { ...EMPTY_COUNTS };
  const byRule = new Map();
  for (const check of checks) {
    if (typeof check?.checkId !== 'string' || !getRule(check.checkId) || !STATUSES.includes(check.status)) {
      throw new Error('Invalid check');
    }
    const counts = byRule.get(check.checkId) ?? { ...EMPTY_COUNTS };
    counts[check.status] += 1;
    totals[check.status] += 1;
    byRule.set(check.checkId, counts);
  }
  return { byRule, totals };
}

export function loadBaseline(file) {
  const content = readFileSafe(file);
  if (content === null) throw new Error('Unreadable baseline');
  const report = JSON.parse(content);
  if (report?.schemaVersion !== 1 || !Array.isArray(report.checks) || !Array.isArray(report.findings)) {
    throw new Error('Unsupported baseline');
  }
  const { byRule, totals } = summarize(report.checks);
  const reported = summarize(report.findings);
  if (RULES.some(rule => !byRule.has(rule.id) ||
      byRule.get(rule.id).failed !== (reported.byRule.get(rule.id)?.failed ?? 0)) ||
      STATUSES.some(status => totals[status] !== report.coverage?.[status]) ||
      reported.totals.failed !== report.findings.length) {
    throw new Error('Inconsistent baseline');
  }
  return byRule;
}

export function compareBaseline(baseline, report) {
  const { byRule: current } = summarize(report.checks);
  const changes = [];
  const reducedCoverage = [];
  for (const rule of RULES) {
    if (rule.id === 'IAM-003') continue;
    const before = baseline.get(rule.id);
    const after = current.get(rule.id);
    if (before.failed !== after.failed) {
      changes.push({
        checkId: rule.id,
        checkName: rule.name,
        severity: rule.severity,
        change: after.failed > before.failed ? (before.failed ? 'increased' : 'new') : 'decreased',
        baselineCount: before.failed,
        currentCount: after.failed,
      });
    }
    if (after.inconclusive > before.inconclusive ||
      (after.skipped > 0 && before.passed + before.failed > 0 && after.passed + after.failed === 0)) {
      reducedCoverage.push(rule.id);
    }
  }
  let status = 'no-regression';
  if (changes.some(change => change.currentCount > change.baselineCount)) status = 'regressed';
  else if (reducedCoverage.length) status = 'inconclusive';
  return { status, changes, reducedCoverage };
}
