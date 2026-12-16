import { lstatSync } from 'node:fs';
import path from 'node:path';
import { parseEnv } from 'node:util';
import { isIP } from 'node:net';
import yaml from 'js-yaml';
import { readFileSafe, findFiles } from '../utils/fileUtils.js';

const databasePorts = new Set([5432, 3306, 27017, 6379, 1433]);

export async function inspectFiles(targetDir, rule, resource, patterns, inspect) {
  const checks = [];
  for (const file of await findFiles(targetDir, patterns)) {
    let outcome;
    try {
      const content = readFileSafe(file);
      outcome = content === null ? ['inconclusive', 'unreadable'] : inspect(content, file);
    } catch {
      outcome = ['inconclusive', 'unreadable'];
    }
    if (outcome) {
      const [status, observation] = outcome;
      checks.push({ rule, resource, file, status, observation });
    }
  }
  return checks.length ? checks : [{ rule, status: 'skipped', observation: 'no-input' }];
}

function inspectSecrets(content, file) {
  if (/\.(?:example|sample|template|dist)$/i.test(file)) return null;
  const env = parseEnv(content);
  const accessKey = env.AWS_ACCESS_KEY_ID ?? env.AWS_ACCESS_KEY ?? '';
  const secretKey = env.AWS_SECRET_ACCESS_KEY ?? env.AWS_SECRET_KEY ?? '';
  if (/^(?:AKIA|ASIA)[A-Z0-9]{16}$/.test(accessKey) && /^[A-Za-z0-9/+]{40}$/.test(secretKey)) {
    return ['failed', 'secret-aws'];
  }
  for (const value of Object.values(env)) {
    if (/^sk_live_[a-zA-Z0-9]+$/.test(value)) return ['failed', 'secret-stripe'];
    if (/^xox[bap]-[0-9A-Za-z-]+$/.test(value)) return ['failed', 'secret-slack'];
    if (/^gh[po]_[a-zA-Z0-9]{36}$/.test(value)) return ['failed', 'secret-github'];
  }
  return ['passed', 'secret-no-match'];
}

function inspectDatabaseTls(content, file) {
  if (/\.(?:example|sample|template|dist)$/i.test(file)) return null;
  const env = parseEnv(content);
  const connection = env.POSTGRES_URL ?? env.DATABASE_URL ?? env.DB_URL;
  let mode = env.POSTGRES_SSLMODE ?? env.DB_SSLMODE ?? env.PGSSLMODE;
  if (connection) {
    if (!/^postgres(?:ql)?:\/\//i.test(connection)) {
      return /^[a-z][a-z0-9+.-]*:\/\//i.test(connection) ? null : ['inconclusive', 'postgres-unknown'];
    }
    if (connection.includes('${')) return ['inconclusive', 'postgres-unknown'];
    mode = new URL(connection).searchParams.get('sslmode');
  } else if (!env.POSTGRES_HOST && !env.PGHOST) {
    return null;
  }
  if (mode === 'disable') return ['failed', 'postgres-tls-disabled'];
  if (['require', 'verify-ca', 'verify-full'].includes(mode)) return ['passed', 'postgres-tls-required'];
  return ['inconclusive', 'postgres-unknown'];
}

function inspectDockerfile(content) {
  if (/^\s*#\s*escape\s*=\s*`/im.test(content)) return ['inconclusive', 'docker-user-unknown'];
  const lines = content.replace(/\\\r?\n/g, ' ').split(/\r?\n/);
  const stages = new Map();
  let user;
  let stage;
  let fromSeen = false;
  for (const line of lines) {
    const from = line.match(/^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i);
    if (from) {
      if (stage) stages.set(stage, user);
      fromSeen = true;
      user = stages.get(from[1].toLowerCase());
      stage = from[2]?.toLowerCase();
    }
    const instruction = line.match(/^\s*USER\s+([^:\s]+)/i);
    if (instruction && fromSeen) user = instruction[1];
    if (/^\s*(RUN|COPY|ADD)\s/i.test(line) && line.includes('<<')) {
      return ['inconclusive', 'docker-user-unknown'];
    }
  }
  if (/^(?:root|0+)$/i.test(user ?? '')) return ['failed', 'docker-root'];
  if (/^[0-9]+$/.test(user ?? '')) return ['passed', 'docker-nonroot'];
  return ['inconclusive', 'docker-user-unknown'];
}

function portMatch(mapping) {
  let host;
  let target;
  if (typeof mapping === 'object' && mapping !== null) {
    if (mapping.mode && !['host', 'ingress'].includes(mapping.mode)) return 'unknown';
    host = mapping.host_ip;
    target = mapping.target;
  } else {
    const match = String(mapping).match(/^(?:(\[[^\]]+\]|[^:]+):)?(?:(\d+):)?(\d+)(?:\/(?:tcp|udp))?$/);
    if (!match) return 'unknown';
    [, host, , target] = match;
    if (host && /^\d+$/.test(host)) host = undefined;
  }
  if (!/^\d+$/.test(String(target))) return 'unknown';
  if (!databasePorts.has(Number(target))) return 'other';
  if (host === undefined || ['0.0.0.0', '::', '[::]'].includes(host)) return 'all';
  if (isIP(String(host).replace(/^\[|\]$/g, ''))) return 'specific';
  return 'unknown';
}

function inspectCompose(content) {
  const compose = yaml.load(content);
  if (!compose?.services || typeof compose.services !== 'object') throw new Error();
  let unknown = false;
  for (const service of Object.values(compose.services)) {
    if (!service || typeof service !== 'object') throw new Error();
    if (service.network_mode === 'host' || service.extends) {
      unknown = true;
      continue;
    }
    if (service.ports === undefined) continue;
    if (!Array.isArray(service.ports)) throw new Error();
    for (const mapping of service.ports) {
      const match = portMatch(mapping);
      if (match === 'all') return ['failed', 'compose-all-interfaces'];
      if (match === 'unknown') unknown = true;
    }
  }
  return unknown ? ['inconclusive', 'compose-unknown'] : ['passed', 'compose-no-match'];
}

function inspectLockfiles(content, file) {
  const manifest = JSON.parse(content);
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)) throw new Error();
  const lockfiles = ['package-lock.json', 'npm-shrinkwrap.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lock', 'bun.lockb'];
  const hasLockfile = lockfiles.some(name => {
    // The presence check covers binary lockfiles as well.
    try {
      return lstatSync(path.join(path.dirname(file), name)).isFile();
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
      return false;
    }
  });
  return hasLockfile ? ['passed', 'lock-present'] : ['failed', 'lock-missing'];
}

function inspectWorkflow(content) {
  const workflow = yaml.load(content);
  const triggers = workflow?.on;
  if (!triggers) throw new Error();
  const hasPrivilegedTrigger = triggers === 'pull_request_target' ||
    (Array.isArray(triggers) && triggers.includes('pull_request_target')) ||
    (typeof triggers === 'object' && Object.hasOwn(triggers, 'pull_request_target'));
  return hasPrivilegedTrigger ? ['inconclusive', 'workflow-review'] : ['passed', 'workflow-no-trigger'];
}

const envFiles = ['**/.env', '**/.env.*'];
export async function runFileScanner(targetDir) {
  const checks = await Promise.all([
    inspectFiles(targetDir, 'IAM-002', 'Environment file', envFiles, inspectSecrets),
    inspectFiles(targetDir, 'DB-001', 'Environment file', envFiles, inspectDatabaseTls),
    inspectFiles(targetDir, 'INFRA-001', 'Dockerfile', ['**/Dockerfile', '**/Dockerfile.*'], inspectDockerfile),
    inspectFiles(targetDir, 'INFRA-002', 'Compose file',
      ['**/{docker-compose,compose}.{yml,yaml}', '**/{docker-compose,compose}.*.{yml,yaml}'], inspectCompose),
    inspectFiles(targetDir, 'INFRA-003', 'Package manifest', ['package.json'], inspectLockfiles),
    inspectFiles(targetDir, 'INFRA-004', 'Workflow file', ['.github/workflows/*.{yml,yaml}'], inspectWorkflow),
  ]);
  const sources = await findFiles(targetDir, ['**/*.{js,ts,py,go,rb}', 'package.json', 'requirements.txt', 'pyproject.toml']);
  checks.push([sources.length
    ? { rule: 'LOG-001', resource: 'Application', status: 'inconclusive', observation: 'logging-review' }
    : { rule: 'LOG-001', status: 'skipped', observation: 'no-input' }]);
  return checks.flat();
}
