import { detectProjectType } from '../utils/detect.js';
import { runFileScanner } from '../scanner/fileScanner.js';
import { runGitScanner } from '../scanner/gitScanner.js';
import { runDbScanner } from '../scanner/dbScanner.js';
import { runAwsScanner, checkRootMfa } from '../scanner/awsScanner.js';
import { buildReport } from '../output/report.js';

async function collect(run, rules) {
  try {
    return await run();
  } catch {
    return rules.map(rule => ({ rule, status: 'inconclusive', observation: 'scan-error' }));
  }
}

export async function scanTarget(targetDir, aws) {
  const project = detectProjectType(targetDir);
  const [files, policies, database, git, live] = await Promise.all([
    collect(() => runFileScanner(targetDir), ['IAM-002', 'DB-001', 'INFRA-001', 'INFRA-002', 'INFRA-003', 'INFRA-004', 'LOG-001']),
    collect(() => runAwsScanner(targetDir), ['IAM-001']),
    collect(() => runDbScanner(targetDir), ['DB-002']),
    collect(() => runGitScanner(targetDir), ['GIT-001']),
    checkRootMfa(aws),
  ]);
  const checks = [...files, ...policies, ...database, ...git, live];
  return { project, checks, live, report: buildReport(checks, project.type) };
}
