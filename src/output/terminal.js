import path from 'node:path';
import chalk from 'chalk';
import { formatReport } from './report.js';

export function printReport(report, checks, targetDir) {
  console.log(chalk.bold(formatReport(report).trimEnd()));
  const files = [...new Set(checks.map(check => check.file).filter(Boolean))];
  if (!files.length) return;
  console.log('\nLocal resource locations');
  for (const [index, file] of files.entries()) {
    const location = JSON.stringify(path.relative(targetDir, file))
      .replace(/[\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, char =>
        '\\u' + char.charCodeAt(0).toString(16).padStart(4, '0'));
    console.log('  #' + (index + 1) + '  ' + location);
  }
}
