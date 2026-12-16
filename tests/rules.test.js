import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { runFileScanner } from '../src/scanner/fileScanner.js';
import { runAwsScanner } from '../src/scanner/awsScanner.js';

let target;
beforeEach(async () => { target = await mkdtemp(path.join(os.tmpdir(), 'deltarq-rules-')); });
afterEach(async () => { await rm(target, { recursive: true, force: true }); });

async function put(name, content) {
  const file = path.join(target, name);
  await mkdir(path.dirname(file), { recursive: true });
  await writeFile(file, content);
}

async function local(rule) {
  return (await runFileScanner(target)).filter(check => check.rule === rule);
}

describe('Local configuration checks', () => {
  it('reports lockfile presence, absence and invalid manifests', async () => {
    expect((await local('INFRA-003'))[0].status).toBe('skipped');
    await put('package.json', '{}');
    expect((await local('INFRA-003'))[0].status).toBe('failed');
    await put('bun.lock', '{}');
    expect((await local('INFRA-003'))[0].status).toBe('passed');
    await put('package.json', '{');
    expect((await local('INFRA-003'))[0].status).toBe('inconclusive');
  });

  it('marks the privileged GitHub trigger for review and ignores comments', async () => {
    await put('.github/workflows/test.yml', 'on: [pull_request, pull_request_target]\n');
    expect((await local('INFRA-004'))[0]).toMatchObject({ status: 'inconclusive', observation: 'workflow-review' });
    await put('.github/workflows/test.yml', 'on: pull_request\n# pull_request_target:\n');
    expect((await local('INFRA-004'))[0].status).toBe('passed');
  });

  it.each([
    ['STRIPE_API_KEY=sk_live_mockkeystripe', 'secret-stripe'],
    ['SLACK_TOKEN=xoxb-mockkeyslack', 'secret-slack'],
    ['GH_TOKEN=ghp_mockkeygithubAAAAAAAAAAAAAAAAAAAAAAA', 'secret-github'],
  ])('recognizes a credential format without reporting its value', async (input, observation) => {
    await put('.env.example', input);
    expect((await local('IAM-002'))[0].status).toBe('skipped');
    await put('.env', input);
    const [finding] = await local('IAM-002');
    expect(finding).toMatchObject({ status: 'failed', observation });
    expect(JSON.stringify(finding)).not.toContain(input);
  });

  it('reports explicit PostgreSQL TLS disablement without inferring network reachability', async () => {
    await put('.env', 'DATABASE_URL=postgres://user:password@private.example/test?sslmode=disable');
    expect((await local('DB-001'))[0].observation).toBe('postgres-tls-disabled');
    await put('.env', 'DATABASE_URL=postgresql://example/test');
    expect((await local('DB-001'))[0].status).toBe('inconclusive');
    await put('.env', 'DATABASE_URL=postgresql://example/test?sslmode=verify-full');
    expect((await local('DB-001'))[0].status).toBe('passed');
  });

  it('uses the final Docker stage and avoids assuming the base image user', async () => {
    await put('Dockerfile', 'FROM node AS build\nUSER root\nFROM node\n');
    expect((await local('INFRA-001'))[0].status).toBe('inconclusive');
    await put('Dockerfile', 'FROM node AS build\nUSER 0:1000\nFROM build\n');
    expect((await local('INFRA-001'))[0].status).toBe('failed');
    await put('Dockerfile', 'FROM node\nUSER 1000:1000\n');
    expect((await local('INFRA-001'))[0].status).toBe('passed');
  });

  it('matches actual Compose target ports and parses long syntax', async () => {
    await put('compose.yml', 'services:\n  db:\n    ports: ["127.0.0.1:5432:5432", "15432:3000"]\n');
    expect((await local('INFRA-002'))[0].status).toBe('passed');
    await put('compose.yml', 'services:\n  db:\n    ports:\n      - target: 5432\n        published: 11111\n        host_ip: "::"\n');
    expect((await local('INFRA-002'))[0].status).toBe('failed');
  });
});

describe('Local IAM policies', () => {
  it('requires both wildcards in the same unconditional Allow statement', async () => {
    await put('policy.json', JSON.stringify({ Statement: [
      { Effect: 'Deny', Action: '*', Resource: '*' },
      { Effect: 'Allow', Action: '*', Resource: 'specific' },
      { Effect: 'Allow', Action: 's3:GetObject', Resource: '*' },
    ] }));
    expect((await runAwsScanner(target))[0].status).toBe('passed');
    await put('policy.json', JSON.stringify({ Statement: { Effect: 'Allow', Action: ['*'], Resource: '*' } }));
    expect((await runAwsScanner(target))[0].status).toBe('failed');
  });

  it('preserves malformed and conditional policies as inconclusive', async () => {
    await put('bad-policy.json', '{');
    await put('serverless.yml', 'provider:\n  iamRoleStatements:\n    - Effect: Allow\n      Action: "*"\n      Resource: "*"\n      Condition: { Bool: { aws:MultiFactorAuthPresent: true } }\n');
    expect((await runAwsScanner(target)).map(check => check.status)).toEqual(['inconclusive', 'inconclusive']);
  });

  it('parses CloudFormation inline policies alongside intrinsic tags', async () => {
    await put('template.yml', 'Resources:\n  Policy:\n    Type: AWS::IAM::ManagedPolicy\n    Properties:\n      Description: !Ref AWS::StackName\n      PolicyDocument:\n        Statement:\n          Effect: Allow\n          Action: "*"\n          Resource: "*"\n');
    expect((await runAwsScanner(target))[0].status).toBe('failed');
  });
});
