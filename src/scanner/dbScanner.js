import { inspectFiles } from './fileScanner.js';

export function runDbScanner(targetDir) {
  return inspectFiles(targetDir, 'DB-002', 'Application or environment file',
    ['**/*.{js,ts,py,rb,go}', '**/.env', '**/.env.*'], (content, file) => {
      if (/\.(?:example|sample|template|dist)$/i.test(file)) return null;
      const candidate = /^\s*(?:DATABASE_URL|POSTGRES_URL|DB_URL)\s*=/m.test(content) ||
        /\b(?:createPool|create_engine|ConnectionPool|Sequelize)\s*\(|\bnew\s+Pool\s*\(/.test(content);
      return candidate ? ['inconclusive', 'pool-review'] : null;
    });
}
