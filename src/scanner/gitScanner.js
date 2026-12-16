import path from 'node:path';
import { lstatSync } from 'node:fs';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';

const git = promisify(execFile);

export async function runGitScanner(targetDir) {
  const result = { rule: 'GIT-001', resource: 'Git repository' };
  try {
    lstatSync(path.join(targetDir, '.git'));
  } catch (error) {
    return [{ ...result, status: error.code === 'ENOENT' ? 'skipped' : 'inconclusive',
      observation: error.code === 'ENOENT' ? 'no-git' : 'git-unavailable' }];
  }
  const env = { ...process.env, GIT_OPTIONAL_LOCKS: '0', GIT_NO_LAZY_FETCH: '1' };
  for (const key of ['GIT_DIR', 'GIT_WORK_TREE', 'GIT_COMMON_DIR', 'GIT_INDEX_FILE',
    'GIT_OBJECT_DIRECTORY', 'GIT_ALTERNATE_OBJECT_DIRECTORIES', 'GIT_NAMESPACE']) delete env[key];
  const run = args => git('git', ['-c', 'core.fsmonitor=false', ...args], {
    cwd: targetDir, timeout: 5000, maxBuffer: 64 * 1024, windowsHide: true,
    env,
  });
  const checks = [];
  try {
    await run(['check-ignore', '--no-index', '--quiet', '--', '.env']);
    checks.push({ ...result, status: 'passed', observation: 'git-ignore-present' });
  } catch (error) {
    checks.push(error.code === 1
      ? { ...result, status: 'failed', observation: 'git-ignore-missing' }
      : { ...result, status: 'inconclusive', observation: 'git-unavailable' });
  }
  try {
    const { stdout: tracked } = await run(['ls-files', '-z', '--', '.env', ':(glob)**/.env']);
    const { stdout: history } = await run(['log', '--all', 'HEAD', '--format=%H', '-n', '1', '--', '.env', ':(glob)**/.env'])
      .catch(async error => {
        // An unborn repository has no HEAD but may still have other refs.
        if (error.code !== 128) throw error;
        return run(['log', '--all', '--format=%H', '-n', '1', '--', '.env', ':(glob)**/.env']);
      });
    checks.push(tracked || history
      ? { ...result, status: 'failed', observation: 'git-env-tracked' }
      : { ...result, status: 'passed', observation: 'git-env-absent' });
  } catch {
    checks.push({ ...result, status: 'inconclusive', observation: 'git-unavailable' });
  }
  return checks;
}
