import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import yaml from 'js-yaml';
import { findFiles, readFileSafe } from '../utils/fileUtils.js';

const execFileAsync = promisify(execFile);
const patterns = [
  '**/*policy*.json', '**/*iam*.json', '**/role*.json', '**/*permissions*.json',
  '**/serverless.{yml,yaml}', '**/template.{json,yml,yaml}', '**/sam.{json,yml,yaml}',
];

const templateSchema = yaml.DEFAULT_SCHEMA.extend(['scalar', 'sequence', 'mapping'].map(kind =>
  new yaml.Type('!', { kind, multi: true, construct: () => ({ unresolved: true }) })
));
const array = value => Array.isArray(value) ? value : [value];
const record = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const wildcard = value => array(value).includes('*');
const literals = value => array(value).every(item => typeof item === 'string' && !item.includes('${'));

function inlinePolicies(document) {
  if (!record(document)) return [];
  const candidates = [];
  if ('Statement' in document || 'PolicyDocument' in document || document.Version === '2012-10-17') {
    candidates.push(document.PolicyDocument ?? document);
  }
  const serverless = document.provider;
  for (const statements of [serverless?.iamRoleStatements, serverless?.iam?.role?.statements]) {
    if (statements !== undefined) candidates.push({ Statement: statements });
  }
  const resources = document.Resources ?? document.resources?.Resources;
  if (record(resources)) {
    for (const resource of Object.values(resources)) {
      const properties = resource?.Properties;
      if (typeof resource?.Type !== 'string' || !properties) continue;
      if (resource.Type.startsWith('AWS::IAM::') && 'PolicyDocument' in properties) {
        candidates.push(properties.PolicyDocument);
      }
      if (['AWS::IAM::Role', 'AWS::IAM::User', 'AWS::IAM::Group',
        'AWS::Serverless::Function', 'AWS::Serverless::StateMachine'].includes(resource.Type) &&
        properties.Policies !== undefined) {
        for (const policy of array(properties.Policies)) {
          if (record(policy) && 'PolicyDocument' in policy) candidates.push(policy.PolicyDocument);
          else if (record(policy) && 'Statement' in policy) candidates.push(policy);
          else if (resource.Type.startsWith('AWS::IAM::') || typeof policy === 'object') candidates.push(null);
        }
      }
    }
  }
  return candidates;
}

function evaluatePolicy(document) {
  let incomplete = false;
  let broad = false;
  for (const statement of array(document?.Statement)) {
    if (statement?.Effect === 'Deny') continue;
    if (statement?.Effect !== 'Allow') {
      incomplete = true;
      continue;
    }
    if ('Condition' in statement || 'NotAction' in statement || 'NotResource' in statement ||
      !literals(statement.Action) || !literals(statement.Resource)) {
      incomplete = true;
      continue;
    }
    if (wildcard(statement.Action) && wildcard(statement.Resource)) broad = true;
  }
  return { broad, incomplete };
}

export async function runAwsScanner(targetDir) {
  const checks = [];
  const files = await findFiles(targetDir, patterns);
  for (const file of files) {
    const result = { rule: 'IAM-001', resource: 'IAM configuration file', file };
    try {
      const content = readFileSafe(file);
      if (content === null) throw new Error();
      const parsed = path.extname(file) === '.json' ? JSON.parse(content) : yaml.load(content, { schema: templateSchema });
      const policies = inlinePolicies(parsed).map(evaluatePolicy);
      if (!policies.length) continue;
      if (policies.some(policy => policy.broad)) {
        checks.push({ ...result, status: 'failed', observation: 'iam-wildcard' });
      }
      if (policies.some(policy => policy.incomplete)) {
        checks.push({ ...result, status: 'inconclusive', observation: 'iam-unresolved' });
      }
      if (!policies.some(policy => policy.broad || policy.incomplete)) {
        checks.push({ ...result, status: 'passed', observation: 'iam-no-wildcard' });
      }
    } catch {
      checks.push({ ...result, status: 'inconclusive', observation: 'unreadable' });
    }
  }
  return checks.length ? checks : [{ rule: 'IAM-001', status: 'skipped', observation: 'no-input' }];
}

async function requestAws(options, command, query) {
  const { stdout } = await execFileAsync('aws', [
    ...command, '--profile', options.profile, '--region', options.region,
    '--output', 'json', '--query', query, '--no-cli-pager', '--no-cli-auto-prompt',
    '--cli-connect-timeout', '5', '--cli-read-timeout', '5',
  ], {
    timeout: options.timeout * 1000,
    maxBuffer: 64 * 1024,
    windowsHide: true,
    env: {
      ...process.env,
      AWS_MAX_ATTEMPTS: '2',
      AWS_RETRY_MODE: 'standard',
      AWS_IGNORE_CONFIGURED_ENDPOINT_URLS: 'true',
      AWS_EC2_METADATA_DISABLED: 'true',
    },
  });
  return JSON.parse(stdout);
}

function awsFailure(error) {
  if (error.code === 'ENOENT') return 'aws-cli-missing';
  if (error.killed || error.code === 'ETIMEDOUT' || /timed out|timeout/i.test(error.stderr ?? '')) return 'aws-timeout';
  if (/AccessDenied|UnauthorizedOperation|not authorized/i.test(error.stderr ?? '')) return 'aws-denied';
  if (/credentials|ExpiredToken|InvalidClientTokenId|SSO session|config profile/i.test(error.stderr ?? '')) return 'aws-auth';
  return 'aws-request-failed';
}

export async function checkRootMfa(options, request = requestAws) {
  const result = { rule: 'IAM-003', resource: 'AWS account root user' };
  if (!options) return { ...result, status: 'skipped', observation: 'aws-opt-in' };
  try {
    const account = await request(options, ['sts', 'get-caller-identity'], 'Account');
    if (typeof account !== 'string' || !/^[0-9]{12}$/.test(account)) {
      return { ...result, status: 'inconclusive', observation: 'aws-response' };
    }
    if (account !== options.account) {
      return { ...result, status: 'inconclusive', observation: 'aws-account-mismatch' };
    }
    const summary = await request(options, ['iam', 'get-account-summary'],
      'SummaryMap.{mfa:AccountMFAEnabled,password:AccountPasswordPresent}');
    if (summary?.mfa === 1) return { ...result, status: 'passed', observation: 'aws-mfa-enabled' };
    if (summary?.mfa === 0 && summary.password === 0) {
      return { ...result, status: 'skipped', observation: 'aws-no-root-password' };
    }
    if (summary?.mfa === 0 && summary.password === 1) {
      return { ...result, status: 'failed', observation: 'aws-mfa-disabled' };
    }
    return { ...result, status: 'inconclusive', observation: 'aws-response' };
  } catch (error) {
    return { ...result, status: 'inconclusive', observation: awsFailure(error) };
  }
}
