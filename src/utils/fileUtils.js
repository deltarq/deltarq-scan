import fs from 'fs';
import path from 'path';
import { glob } from 'glob';

/**
 * Safely read a file, returning null if it doesn't exist or errors
 */
export function readFileSafe(filePath) {
  let descriptor;
  try {
    if (!fs.lstatSync(filePath).isFile()) return null;
    descriptor = fs.openSync(filePath, 'r');
    const maxBytes = 2 * 1024 * 1024;
    const size = fs.fstatSync(descriptor).size;
    if (size > maxBytes) return null;
    const buffer = Buffer.alloc(size + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const count = fs.readSync(descriptor, buffer, offset, buffer.length - offset, null);
      if (!count) break;
      offset += count;
    }
    if (offset > size || buffer.subarray(0, offset).includes(0)) return null;
    return buffer.toString('utf-8', 0, offset);
  } catch {
    return null;
  } finally {
    if (descriptor !== undefined) fs.closeSync(descriptor);
  }
}

/**
 * Check if a file exists
 */
export function fileExists(filePath) {
  try {
    return fs.existsSync(filePath);
  } catch {
    return false;
  }
}

/**
 * Find files matching glob patterns in a directory
 * @param {string} baseDir - Directory to search in
 * @param {string[]} patterns - Glob patterns to match
 * @returns {Promise<string[]>} Array of matched file paths
 */
export async function findFiles(baseDir, patterns) {
  const results = await glob(patterns, {
    cwd: baseDir,
    absolute: true,
    nodir: true,
    dot: true,
    ignore: ['**/node_modules/**', '**/.git/**', '**/.aws/**', '**/dist/**', '**/build/**', '**/.next/**', '**/.vercel/**', '**/coverage/**', '**/.out/**'],
  });
  const root = await fs.promises.realpath(baseDir);
  const files = [];
  for (const file of [...new Set(results)].sort()) {
    try {
      const canonical = await fs.promises.realpath(file);
      const relative = path.relative(root, canonical);
      if (relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)) continue;
      files.push(file);
    } catch {
      // Preserve unreadable candidates so scanners can mark coverage as incomplete.
      files.push(file);
    }
  }
  return files;
}

/**
 * Resolve a target path, defaulting to CWD
 */
export function resolveTargetDir(targetArg) {
  if (targetArg) {
    return path.resolve(targetArg);
  }
  return process.cwd();
}
