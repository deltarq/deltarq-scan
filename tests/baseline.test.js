import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { spawnSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const cli = fileURLToPath(new URL('../bin/deltarq-scan.js', import.meta.url));
const broad = '{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}';

describe('Baseline CLI', () => {
  let temp;
  let target;
  let baseline;
  const scan = (...args) => spawnSync(process.execPath, [cli, target, ...args], { encoding: 'utf8' });
  const put = (name, contents) => writeFile(path.join(target, name), contents);

  beforeEach(async () => {
    temp = await mkdtemp(path.join(os.tmpdir(), 'deltarq-baseline-'));
    target = path.join(temp, 'checkout');
    baseline = path.join(temp, 'baseline.json');
    await mkdir(target);
    await put('iam-policy.json', broad);
    const result = scan('--json', '--output', baseline);
    expect(result.status).toBe(0);
  });
  afterEach(async () => { await rm(temp, { recursive: true, force: true }); });

  it('leaves existing findings visible without blocking the gate', async () => {
    const unchanged = scan('--baseline', baseline, '--json');
    expect(unchanged.status).toBe(0);
    const report = JSON.parse(unchanged.stdout);
    expect(report.findings).toHaveLength(1);
    expect(report.comparison).toEqual({ status: 'no-regression', changes: [], reducedCoverage: [] });
    expect(unchanged.stdout).not.toContain(baseline);
  });

  it('blocks a new rule and an increase in an existing rule', async () => {
    await put('additional-policy.json', broad);
    await put('package.json', '{}');
    const changed = scan('--baseline', baseline, '--json');
    expect(changed.status).toBe(1);
    expect(JSON.parse(changed.stdout).comparison).toMatchObject({
      status: 'regressed',
      changes: expect.arrayContaining([
        expect.objectContaining({ checkId: 'IAM-001', change: 'increased', baselineCount: 1, currentCount: 2 }),
        expect.objectContaining({ checkId: 'INFRA-003', change: 'new', baselineCount: 0, currentCount: 1 }),
      ]),
    });
    expect(changed.stdout).not.toContain('additional-policy.json');
  });

  it('marks newly unreadable evidence as inconclusive rather than clearing the gate', async () => {
    await put('iam-policy.json', '{');
    const result = scan('--baseline', baseline, '--json');
    expect(result.status).toBe(3);
    expect(JSON.parse(result.stdout).comparison).toMatchObject({
      status: 'inconclusive',
      reducedCoverage: ['IAM-001'],
    });
  });

  it('rejects partial or missing baseline reports', async () => {
    expect(scan('--baseline', path.join(temp, 'missing.json')).status).toBe(2);
    await writeFile(baseline, '{"schemaVersion":1,"checks":[],"findings":[]}');
    expect(scan('--baseline', baseline).status).toBe(2);
  });
});
