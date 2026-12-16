#!/usr/bin/env node

import { realpath, stat, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { parseArgs } from 'node:util';
import { resolveTargetDir } from '../src/utils/fileUtils.js';
import { scanTarget } from '../src/engine/scan.js';
import { calculateScore } from '../src/engine/aggregator.js';
import { compareBaseline, loadBaseline } from '../src/engine/baseline.js';
import { anonymizeScanResults } from '../src/engine/anonymizer.js';
import { printReport } from '../src/output/terminal.js';
import { formatReport } from '../src/output/report.js';
import { renderSecurityPack } from '../src/output/securityPack.js';
import { uploadWithConsent } from '../src/output/uploader.js';

const optionTypes = {
  'no-upload': { type: 'boolean' },
  demo: { type: 'boolean' },
  json: { type: 'boolean' },
  verbose: { type: 'boolean' },
  help: { type: 'boolean', short: 'h' },
  output: { type: 'string', short: 'o' },
  baseline: { type: 'string' },
  'aws-account': { type: 'string' },
  'aws-profile': { type: 'string' },
  'aws-region': { type: 'string' },
  'aws-timeout': { type: 'string' },
};

const help = `DELTARQ Scan
Usage: deltarq-scan [target-dir] [options]

  --demo                      Run on the built-in sample project. No target directory needed
  --json                      Print the redacted report as JSON
  --output, -o FILE            Save a .html security pack or a .txt or .json report
  --baseline FILE             Compare with a saved JSON report and block new findings in CI
  --no-upload                 Skip optional dashboard sharing
  --verbose                   Preview local metadata before sharing
  --aws-account ID            Authorized 12-digit AWS account
  --aws-profile NAME          Configured AWS CLI v2 profile
  --aws-region REGION         AWS region in the account's partition
  --aws-timeout SECONDS       Deadline per AWS command, 1–60 (default 20)
  --help, -h                  Show this help

Supply the account, profile, and region together to enable the read-only root MFA check.`;

function parseOptions() {
  const { values, positionals } = parseArgs({ options: optionTypes, allowPositionals: true });
  if (positionals.length > 1) throw new Error('Specify at most one target directory.');
  if (values.demo && positionals.length) throw new Error('Use --demo on its own, without a target directory.');
  const profile = values['aws-profile'];
  const account = values['aws-account'];
  const region = values['aws-region'];
  const timeout = values['aws-timeout'];
  const live = [profile, account, region, timeout].some(value => value !== undefined);
  if (live && (!/^[A-Za-z0-9_][A-Za-z0-9_.@+-]{0,127}$/.test(profile ?? '') ||
      !/^[0-9]{12}$/.test(account ?? '') || !/^[a-z]{2}(?:-[a-z0-9]+)+-\d+$/.test(region ?? ''))) {
    throw new Error('Provide a valid AWS account ID, profile name, and region together.');
  }
  if (timeout !== undefined && (!/^\d{1,2}$/.test(timeout) || Number(timeout) < 1 || Number(timeout) > 60)) {
    throw new Error('The AWS timeout must be an integer from 1 to 60 seconds.');
  }
  if (values.output !== undefined && !/\.(html|json|txt)$/i.test(values.output)) {
    throw new Error('Choose a .html, .json, or .txt output filename.');
  }
  if (values.baseline !== undefined && (!values.baseline.trim() || live)) {
    throw new Error('The baseline option requires a JSON report path and a local-only scan.');
  }
  return { values, target: positionals[0], aws: live ? { profile, account, region, timeout: Number(timeout ?? 20) } : undefined };
}

async function main() {
  let options;
  try {
    options = parseOptions();
  } catch (error) {
    const known = !error.code;
    console.error(known ? error.message : 'Invalid arguments. Run deltarq-scan --help for usage.');
    process.exitCode = 2;
    return;
  }
  const { values, target, aws } = options;
  if (values.help) {
    console.log(help);
    return;
  }
  let baseline;
  if (values.baseline !== undefined) {
    try {
      baseline = loadBaseline(values.baseline);
    } catch {
      console.error('Could not load the baseline. Use a complete DELTARQ JSON report (schema 1, up to 2 MiB).');
      process.exitCode = 2;
      return;
    }
  }
  let targetDir;
  try {
    const rawTarget = values.demo ? fileURLToPath(new URL('../demo/', import.meta.url)) : resolveTargetDir(target);
    targetDir = await realpath(rawTarget);
    if (!(await stat(targetDir)).isDirectory()) throw new Error();
  } catch {
    console.error('The scan target must be an accessible directory.');
    process.exitCode = 2;
    return;
  }

  const { project, checks, live, report } = await scanTarget(targetDir, aws);
  if (baseline) report.comparison = compareBaseline(baseline, report);
  const json = JSON.stringify(report, null, 2) + '\n';
  if (values.output) {
    try {
      const extension = values.output.split('.').at(-1).toLowerCase();
      const contents = extension === 'html' ? renderSecurityPack(report, { requestedAws: Boolean(aws) })
        : extension === 'json' ? json : formatReport(report);
      await writeFile(values.output, contents, { flag: 'wx', mode: 0o600 });
    } catch (error) {
      console.error(error.code === 'EEXIST' ? 'The report destination already exists.' : 'Could not write the report file.');
      process.exitCode = 2;
      return;
    }
  }

  const findings = report.findings.map(finding => ({ rule: finding.checkId, severity: finding.severity, passed: false }));
  const score = calculateScore(findings);
  if (values.json) {
    process.stdout.write(json);
  } else {
    printReport(report, checks, targetDir, {
      score,
      output: values.output,
      demo: Boolean(values.demo),
    });
    if (!values['no-upload'] && !aws && !baseline && !/\.html$/i.test(values.output ?? '')) {
      const metadata = anonymizeScanResults(findings, { ...score, enterpriseReady: false }, project);
      await uploadWithConsent(metadata, { verbose: values.verbose });
    }
  }

  if (checks.some(check => check.observation === 'scan-error')) process.exitCode = 2;
  else if (report.comparison) {
    if (report.comparison.status === 'regressed') process.exitCode = 1;
    else if (report.comparison.status === 'inconclusive') process.exitCode = 3;
  } else if (aws && live.status === 'inconclusive') process.exitCode = 3;
  else if (score.score < 40) process.exitCode = 1;
}

main().catch(() => {
  console.error('DELTARQ Scan could not complete.');
  process.exitCode = 2;
});
