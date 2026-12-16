import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { execFileSync, spawnSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkRootMfa } from '../src/scanner/awsScanner.js';
import { runGitScanner } from '../src/scanner/gitScanner.js';
import { createApp } from '../server.js';

const aws = { account: '123456789012', profile: 'audit', region: 'us-east-1', timeout: 20 };

describe('Opt-in AWS root MFA', () => {
  it('makes no requests by default and stops after identity on account mismatch', async () => {
    const request = vi.fn().mockResolvedValue('123456789013');
    expect((await checkRootMfa(undefined, request)).status).toBe('skipped');
    expect(request).not.toHaveBeenCalled();
    expect(await checkRootMfa(aws, request)).toMatchObject({ status: 'inconclusive', observation: 'aws-account-mismatch' });
    expect(request).toHaveBeenCalledExactlyOnceWith(aws, ['sts', 'get-caller-identity'], 'Account');
  });

  it.each([
    [{ mfa: 1 }, 'passed', 'aws-mfa-enabled'],
    [{ mfa: 0, password: 1 }, 'failed', 'aws-mfa-disabled'],
    [{ mfa: 0, password: 0 }, 'skipped', 'aws-no-root-password'],
    [{ mfa: 0 }, 'inconclusive', 'aws-response'],
    [{ mfa: '0', password: 1 }, 'inconclusive', 'aws-response'],
  ])('interprets IAM summary %o as %s', async (summary, status, observation) => {
    const request = vi.fn().mockResolvedValueOnce(aws.account).mockResolvedValueOnce(summary);
    expect(await checkRootMfa(aws, request)).toEqual({ rule: 'IAM-003', resource: 'AWS account root user', status, observation });
    expect(request.mock.calls[1][1]).toEqual(['iam', 'get-account-summary']);
  });

  it.each([
    [{ stderr: 'AccessDenied arn:aws:iam::123456789012:role/secret' }, 'aws-denied'],
    [{ killed: true }, 'aws-timeout'],
    [{ code: 'ENOENT' }, 'aws-cli-missing'],
    [{ stderr: 'ExpiredToken sensitive-session-data' }, 'aws-auth'],
    [{ stderr: 'Cannot connect to endpoint' }, 'aws-request-failed'],
  ])('redacts failed requests', async (error, observation) => {
    const request = vi.fn().mockResolvedValueOnce(aws.account).mockRejectedValueOnce(error);
    const result = await checkRootMfa(aws, request);
    expect(result).toMatchObject({ status: 'inconclusive', observation });
    expect(JSON.stringify(result)).not.toContain(aws.account);
    expect(JSON.stringify(result)).not.toContain('sensitive-session-data');
  });
});

describe('CLI reports', () => {
  const cli = fileURLToPath(new URL('../bin/deltarq-scan.js', import.meta.url));
  let target;
  beforeEach(async () => { target = await mkdtemp(path.join(os.tmpdir(), 'deltarq-report-')); });
  afterEach(async () => { await rm(target, { recursive: true, force: true }); });

  const scan = (...args) => spawnSync(process.execPath, [cli, target, ...args], { encoding: 'utf8' });

  it('exports complete findings and explicit coverage with only pseudonymous file labels', async () => {
    const name = '123456789012-arn-internal-policy.json';
    const credential = 'sk_live_mockSensitiveTest';
    await writeFile(path.join(target, name), '{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}');
    await writeFile(path.join(target, '.env'), 'TOKEN=' + credential);
    const output = path.join(target, 'report.json');
    const result = scan('--json', '--output', output);
    expect(result.status).toBe(0);
    expect(result.stderr).toBe('');
    const exported = await readFile(output, 'utf8');
    expect(exported).toBe(result.stdout);
    expect(exported).not.toContain(name);
    expect(exported).not.toContain(target);
    expect(exported).not.toContain(credential);
    const report = JSON.parse(exported);
    expect(report.coverage.failed).toBe(2);
    expect(report.checks.find(check => check.checkId === 'IAM-003').status).toBe('skipped');
    expect(report.findings[0]).toMatchObject({
      checkName: expect.any(String), resource: expect.stringMatching(/^IAM configuration file #\d+$/),
      severity: 'CRITICAL', explanation: expect.any(String), businessImpact: expect.any(String),
      remediation: expect.any(String), documentation: expect.stringMatching(/^https:\/\//),
      evidence: expect.any(String),
    });
    expect(scan('--output', output).status).toBe(2);
    expect(await readFile(output, 'utf8')).toBe(exported);
  });

  it('writes a self-contained text report and rejects bad arguments', async () => {
    const output = path.join(target, 'report.txt');
    expect(scan('--output', output, '--no-upload').status).toBe(0);
    expect(await readFile(output, 'utf8')).toContain('Check results');
    for (const args of [['--bad'], ['extra'], ['--aws-profile', 'audit'],
      ['--aws-account', 'abc', '--aws-region', 'us-east-1', '--aws-profile', 'audit'],
      ['--output', 'report.pdf']]) {
      expect(scan(...args).status).toBe(2);
    }
  });

  it('exports an offline security pack with coverage and redacted evidence', async () => {
    await writeFile(path.join(target, '.env'), 'TOKEN=sk_live_mockSecretForPack');
    await writeFile(path.join(target, '123456789012-private-policy.json'),
      '{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}');
    const output = path.join(target, 'security-review.html');
    const result = scan('--output', output);
    expect(result.status).toBe(0);
    const pack = await readFile(output, 'utf8');
    expect(pack).toContain('<h1>Security Review Pack</h1>');
    expect(pack).toContain('@media print');
    expect(pack).toContain('Remediation');
    expect(pack).toContain('IAM-001');
    expect(pack).toContain('Live AWS checks require an explicit account');
    expect(pack).not.toMatch(/mockSecretForPack|123456789012|private-policy|<script\b|<link\b|<img\b/i);
  });

  it('checks Git paths rather than secret keywords in commit messages', async () => {
    const git = (...args) => execFileSync('git', ['-c', 'user.name=Test', '-c', 'user.email=test@example.invalid',
      '-c', 'core.excludesFile=' + path.join(target, 'absent-ignore'), ...args], { cwd: target, stdio: 'pipe' });
    git('init');
    await writeFile(path.join(target, '.gitignore'), '.env\n');
    git('add', '.gitignore');
    git('commit', '-m', 'Document AWS_SECRET_ACCESS_KEY');
    expect((await runGitScanner(target)).map(check => check.status)).toEqual(['passed', 'passed']);
    await writeFile(path.join(target, '.env'), 'EXAMPLE=placeholder');
    git('add', '-f', '.env');
    expect((await runGitScanner(target))[1]).toMatchObject({ status: 'failed', observation: 'git-env-tracked' });
  });
});

describe('Dashboard metadata boundary', () => {
  it('stores and returns only approved report metadata and refuses to replace an existing scan', async () => {
    const app = createApp();
    const server = app.listen(0, '127.0.0.1');
    await new Promise((resolve, reject) => {
      server.once('listening', resolve);
      server.once('error', reject);
    });
    try {
      const origin = 'http://127.0.0.1:' + server.address().port;
      const url = origin + '/v1/scans';
      const home = await (await fetch(origin + '/')).text();
      expect(home).toContain('A security review pack you can send to buyers.');
      expect(home).toContain('href="/scanner/sample-security-pack"');
      expect(home).toContain('href="/scanner/soc-2-first-step"');
      const guide = await fetch(origin + '/soc-2-first-step');
      expect(guide.status).toBe(200);
      expect(await guide.text()).toContain('Buyer asked for SOC 2? Do this first.');
      const sample = await fetch(origin + '/sample-security-pack');
      expect(sample.status).toBe(200);
      const example = await sample.text();
      expect(example).toContain('Sample Security Review Pack');
      expect(example).toContain('IAM-001');
      expect(example).toContain('INFRA-002');
      expect(example).not.toContain('iam-policy.json');
      const payload = {
        scan_id: '0ed847bc-4cb0-4b3b-8088-f578b6c3bd71',
        project_type: 'sensitive-private-project',
        enterprise_ready: true,
        findings: [{ rule: 'IAM-001', severity: 'LOW', passed: false, file: 'sensitive-filename' }],
        private_note: 'sensitive-account-123456789012',
      };
      const send = () => fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
      expect((await send()).status).toBe(201);
      expect((await send()).status).toBe(409);
      const response = await fetch(url + '/' + payload.scan_id);
      expect(response.headers.get('cache-control')).toBe('no-store');
      const body = await response.text();
      expect(body).not.toContain('sensitive-');
      expect(JSON.parse(body)).toMatchObject({
        project_type: 'unknown', enterprise_ready: false,
        findings: [{ rule: 'IAM-001', severity: 'CRITICAL', passed: false }],
      });
    } finally {
      await new Promise(resolve => server.close(resolve));
    }
  });
});
