import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createClient } from '@supabase/supabase-js';
import { getRule } from './src/rules/index.js';
import { calculateScore } from './src/engine/aggregator.js';
import { scanTarget } from './src/engine/scan.js';
import { renderSecurityPack } from './src/output/securityPack.js';

dotenv.config({ quiet: true });

const publicDir = fileURLToPath(new URL('./public/', import.meta.url));
const fixtureDir = fileURLToPath(new URL('./tests/fixtures/', import.meta.url));
const scanIdPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const projectTypes = new Set(['fastapi', 'django', 'express', 'nextjs', 'golang', 'ruby', 'dotnet', 'unknown']);
const leadLimits = { company_name: 200, business_email: 254, phone_number: 50, industry: 100,
  role: 100, average_deal_size: 80, team_size: 80 };

// Simple in-memory rate limiter for write endpoints. Protects the shared
// database proxy and lead capture routes from abuse. State is per process.
const rateLimitState = new Map();
const RATE_LIMIT_WINDOW_MS = 60_000;
const RATE_LIMIT_MAX_WRITES = 20;
function rateLimitWrite(req, res) {
  const forwarded = req.headers['x-forwarded-for'];
  const ip = (typeof forwarded === 'string' ? forwarded.split(',')[0] : req.socket?.remoteAddress) || 'unknown';
  const now = Date.now();
  let entry = rateLimitState.get(ip);
  if (!entry || now > entry.resetAt) {
    entry = { count: 0, resetAt: now + RATE_LIMIT_WINDOW_MS };
    rateLimitState.set(ip, entry);
  }
  entry.count += 1;
  if (entry.count > RATE_LIMIT_MAX_WRITES) {
    res.status(429).json({ error: 'Too many requests. Please try again later.' });
    return false;
  }
  return true;
}

// Server-side validation for records written through the shared database proxy.
// Returns an error message when the record is invalid, otherwise null.
function validateTableRecord(table, record) {
  if (table === 'contact_submissions') {
    if (typeof record.name !== 'string' || !record.name.trim() || record.name.length > 120) return 'Invalid name.';
    if (typeof record.email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(record.email) || record.email.length > 254) return 'Invalid email.';
    if (typeof record.subject !== 'string' || !record.subject.trim() || record.subject.length > 200) return 'Invalid subject.';
    if (typeof record.message !== 'string' || !record.message.trim() || record.message.length > 4000) return 'Invalid message.';
    return null;
  }
  if (table === 'waitlist') {
    if (typeof record.email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(record.email) || record.email.length > 254) return 'Invalid email.';
    return null;
  }
  if (table === 'leads_scan') {
    if (typeof record.scan_id !== 'string' || !scanIdPattern.test(record.scan_id)) return 'Invalid scan id.';
    if (record.business_email && (typeof record.business_email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(record.business_email))) return 'Invalid email.';
    return null;
  }
  if (table === 'audits') {
    if (typeof record.audit_id !== 'string' || !record.audit_id.trim()) return 'Invalid audit id.';
    if (record.email && (typeof record.email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(record.email))) return 'Invalid email.';
    return null;
  }
  return null;
}

// Tables used by the main website forms, the audit tool, and the scanner dashboard.
const dbTables = new Set(['result_scan', 'leads_scan', 'contact_submissions', 'waitlist', 'audits']);
const dbActions = new Set(['insert', 'upsert', 'select_single']);
const columnPattern = /^[a-z_][a-z0-9_]*$/i;

function projectScan(data) {
  if (!data || typeof data.scan_id !== 'string' || !scanIdPattern.test(data.scan_id) ||
      !Array.isArray(data.findings) || data.findings.length > 32) return null;

  const findings = new Map();
  for (const entry of data.findings) {
    const rule = typeof entry?.rule === 'string' ? getRule(entry.rule) : null;
    if (!rule || typeof entry.passed !== 'boolean') return null;
    const previous = findings.get(rule.id);
    findings.set(rule.id, { rule: rule.id, severity: rule.severity, passed: entry.passed && previous?.passed !== false });
  }
  const score = calculateScore([...findings.values()]);
  return {
    scan_id: data.scan_id.toLowerCase(),
    timestamp: typeof data.timestamp === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(data.timestamp)
      && Number.isFinite(Date.parse(data.timestamp)) ? data.timestamp : new Date().toISOString(),
    scanner_version: typeof data.scanner_version === 'string' && /^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(data.scanner_version)
      ? data.scanner_version : '0.1.0',
    project_type: projectTypes.has(data.project_type) ? data.project_type : 'unknown',
    score: score.score,
    grade: score.grade,
    enterprise_ready: false,
    findings: [...findings.values()],
    drift_detected: false,
    compliance_gap_count: score.uniqueRules,
  };
}

function reportUrlFor(base, id) {
  const root = base.href.endsWith('/') ? base.href : base.href + '/';
  return new URL(`report/${id}`, root).href;
}

function cleanRecord(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return null;
  const entries = Object.entries(data);
  if (entries.length === 0 || entries.length > 40) return null;
  const clean = {};
  for (const [key, value] of entries) {
    if (!columnPattern.test(key) || key.length > 64) return null;
    if (value === null) { clean[key] = null; continue; }
    if (typeof value === 'number' && Number.isFinite(value)) { clean[key] = value; continue; }
    if (Array.isArray(value)) {
      if (value.length > 50 || value.some(item => item !== null &&
          (typeof item !== 'string' && typeof item !== 'number' && typeof item !== 'boolean'))) return null;
      const serialized = JSON.stringify(value);
      if (serialized.length > 4000) return null;
      clean[key] = value;
      continue;
    }
    if (typeof value !== 'string' || value.length > 4000) return null;
    clean[key] = value;
  }
  return clean;
}

async function callGoogleSheets(url, payload) {
  const response = await fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload),
    signal: AbortSignal.timeout(10000),
  });
  if (!response.ok) throw new Error('Sheets request failed');
  return response.json();
}

export function createApp({ database, sheetsUrl, dashboardUrl } = {}) {
  const app = express();
  const scans = new Map();
  let dashboard;
  if (dashboardUrl) {
    dashboard = new URL(dashboardUrl);
    if (!['http:', 'https:'].includes(dashboard.protocol) || dashboard.username || dashboard.password) {
      throw new Error('Set a valid dashboard URL.');
    }
  }
  app.disable('x-powered-by');

  // The main website mounts this function under /scanner. Strip that prefix so
  // the same routes also work when the scanner server runs on its own.
  app.use((req, _res, next) => {
    if (req.url === '/scanner') req.url = '/';
    else if (req.url.startsWith('/scanner/') || req.url.startsWith('/scanner?')) {
      req.url = req.url.slice('/scanner'.length);
    }
    next();
  });

  app.use('/v1', cors(), express.json({ limit: '16kb', inflate: false }));
  app.use(['/v1', '/report', '/report.html'], (_req, res, next) => {
    res.set({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer',
      'X-Robots-Tag': 'noindex, nofollow', 'X-Content-Type-Options': 'nosniff' });
    next();
  });

  app.get('/sample-security-pack', async (_req, res) => {
    // The public demo only scans the bundled fixtures. It accepts no user input.
    const { report } = await scanTarget(fixtureDir);
    if (!report.findings.some(finding => finding.checkId === 'IAM-001') ||
        !report.findings.some(finding => finding.checkId === 'INFRA-002')) {
      return res.status(503).type('text').send('The sample security pack is temporarily unavailable.');
    }
    return res.set('Cache-Control', 'public, max-age=300').type('html').send(renderSecurityPack(report, { sample: true }));
  });

  app.post('/v1/scans', async (req, res) => {
    const scan = projectScan(req.body);
    if (!scan) return res.status(400).json({ error: 'Invalid scan metadata' });
    try {
      if (database) {
        const { error } = await database.from('result_scan').insert(scan);
        if (error) return res.status(error.code === '23505' ? 409 : 503).json({ error: 'Could not save scan' });
      } else if (sheetsUrl) {
        await callGoogleSheets(sheetsUrl, { action: 'upsert', table: 'result_scan', data: scan, onConflict: 'scan_id' });
      } else {
        if (scans.has(scan.scan_id)) return res.status(409).json({ error: 'Scan already exists' });
        if (scans.size === 1000) return res.status(503).json({ error: 'Local report store is full' });
        scans.set(scan.scan_id, scan);
      }
    } catch {
      return res.status(503).json({ error: 'Could not save scan' });
    }
    let base = dashboard;
    if (!base) {
      const host = req.headers['x-forwarded-host'] || req.headers.host || 'localhost:3003';
      const proto = req.headers['x-forwarded-proto'] || (req.socket.encrypted ? 'https' : 'http');
      const prefix = process.env.VERCEL ? '/scanner' : '';
      base = new URL(`${proto}://${host}${prefix}`);
    }
    res.status(201).json({ success: true, report_url: reportUrlFor(base, scan.scan_id) });
  });

  app.get('/v1/scans/:scan_id', async (req, res) => {
    const id = req.params.scan_id.toLowerCase();
    if (!scanIdPattern.test(id)) return res.status(404).json({ error: 'Report not found' });
    let row = scans.get(id);
    try {
      if (database) {
        const { data, error } = await database.from('result_scan')
          .select('scan_id,timestamp,scanner_version,project_type,findings').eq('scan_id', id).maybeSingle();
        if (error) return res.status(503).json({ error: 'Could not retrieve scan' });
        row = data;
      } else if (sheetsUrl) {
        const result = await callGoogleSheets(sheetsUrl, {
          action: 'select_single', table: 'result_scan', filters: [{ key: 'scan_id', value: id }],
        });
        row = result?.data ?? null;
        if (row && typeof row.findings === 'string') {
          try { row.findings = JSON.parse(row.findings); } catch { row.findings = null; }
        }
      }
    } catch {
      return res.status(503).json({ error: 'Could not retrieve scan' });
    }
    const scan = projectScan(row);
    if (!scan) return res.status(404).json({ error: 'Report not found' });
    const finding_details = scan.findings.filter(entry => !entry.passed).map(entry => getRule(entry.rule));
    res.json({ ...scan, finding_details });
  });

  app.post('/v1/leads', async (req, res) => {
    if (!rateLimitWrite(req, res)) return;
    if (!database && !sheetsUrl) return res.status(503).json({ error: 'Contact storage is unavailable' });
    const lead = req.body;
    if (typeof lead?.scan_id !== 'string' || !scanIdPattern.test(lead.scan_id)) {
      return res.status(400).json({ error: 'Invalid contact submission' });
    }
    const data = { scan_id: lead.scan_id.toLowerCase() };
    for (const [name, limit] of Object.entries(leadLimits)) {
      if (lead[name] == null || lead[name] === '') continue;
      if (typeof lead[name] !== 'string' || lead[name].length > limit) {
        return res.status(400).json({ error: 'Invalid contact submission' });
      }
      data[name] = lead[name].trim();
    }
    if (!data.business_email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(data.business_email)) {
      return res.status(400).json({ error: 'Enter a valid business email' });
    }
    try {
      if (database) {
        const { error } = await database.from('leads_scan').insert(data);
        if (error) return res.status(503).json({ error: 'Could not save contact information' });
      } else {
        await callGoogleSheets(sheetsUrl, {
          action: 'insert', table: 'leads_scan', data: { ...data, created_at: new Date().toISOString() },
        });
      }
    } catch {
      return res.status(503).json({ error: 'Could not save contact information' });
    }
    res.status(201).json({ success: true });
  });

  // Shared database proxy used by the main website, waitlist, and audit tool.
  // Only allowlisted tables and actions are accepted. The service key stays on the server.
  app.post('/v1/db', async (req, res) => {
    const payload = req.body;
    const isWrite = payload && (payload.action === 'insert' || payload.action === 'upsert');
    if (isWrite && !rateLimitWrite(req, res)) return;
    if (!payload || typeof payload !== 'object' || !dbActions.has(payload.action) || !dbTables.has(payload.table)) {
      return res.status(400).json({ error: 'Invalid database request' });
    }
    if (payload.action === 'select_single') {
      const filters = Array.isArray(payload.filters) ? payload.filters : [];
      if (filters.length > 5 || filters.some(filter =>
        !filter || typeof filter.key !== 'string' || !columnPattern.test(filter.key) ||
        (typeof filter.value !== 'string' && typeof filter.value !== 'number'))) {
        return res.status(400).json({ error: 'Invalid database request' });
      }
      if (!database && !sheetsUrl) return res.json({ data: null, offline: true });
      try {
        if (sheetsUrl && !database) {
          const result = await callGoogleSheets(sheetsUrl, payload);
          return res.json(result);
        }
        let query = database.from(payload.table).select('*');
        for (const filter of filters) query = query.eq(filter.key, filter.value);
        const { data, error } = await query.maybeSingle();
        if (error) return res.status(503).json({ error: 'Database request failed' });
        return res.json({ data });
      } catch {
        return res.status(503).json({ error: 'Database request failed' });
      }
    }
    const record = cleanRecord(payload.data);
    if (!record) return res.status(400).json({ error: 'Invalid database request' });
    const validationError = validateTableRecord(payload.table, record);
    if (validationError) return res.status(400).json({ error: validationError });
    if (!database && !sheetsUrl) {
      // Local preview accepts writes in memory only. A deployed site must not drop leads silently.
      if (process.env.VERCEL || process.env.NODE_ENV === 'production') {
        return res.status(503).json({ error: 'Contact storage is unavailable' });
      }
      return res.json({ success: true, offline: true });
    }
    try {
      if (sheetsUrl && !database) {
        const result = await callGoogleSheets(sheetsUrl, payload);
        return res.json(result?.success === false ? { error: 'Database request failed' } : result);
      }
      const query = payload.action === 'insert'
        ? database.from(payload.table).insert(record)
        : database.from(payload.table).upsert(record,
          typeof payload.onConflict === 'string' && columnPattern.test(payload.onConflict)
            ? { onConflict: payload.onConflict } : undefined);
      const { error } = await query;
      if (error) return res.status(error.code === '23505' ? 409 : 503).json({ error: 'Database request failed' });
      return res.json({ success: true });
    } catch {
      return res.status(503).json({ error: 'Database request failed' });
    }
  });

  app.get('/report/:scan_id', (req, res) => {
    if (!scanIdPattern.test(req.params.scan_id)) return res.sendStatus(404);
    res.sendFile(path.join(publicDir, 'report.html'));
  });
  app.get('/soc-2-first-step', (_req, res) => {
    res.sendFile(path.join(publicDir, 'soc-2-first-step.html'));
  });
  app.use(express.static(publicDir));
  app.use((error, _req, res, _next) => {
    const status = [400, 413].includes(error.status) ? error.status : 500;
    res.status(status).json({ error: 'The request could not be processed' });
  });
  return app;
}

const endpoint = process.env.DATA_LAYER_ENDPOINT;
const serviceKey = process.env.DATA_LAYER_SERVICE_ROLE_KEY;
if (Boolean(endpoint) !== Boolean(serviceKey)) throw new Error('Configure both the database endpoint and server key.');
const database = endpoint ? createClient(endpoint, serviceKey, {
  auth: { persistSession: false, autoRefreshToken: false },
  global: { fetch: (url, options) => fetch(url, { ...options, signal: AbortSignal.timeout(10000) }) },
}) : undefined;

export const app = createApp({
  database,
  sheetsUrl: process.env.GOOGLE_SCRIPT_URL || undefined,
  dashboardUrl: process.env.DELTARQ_DASHBOARD_URL || undefined,
});
export default app;

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const rawPort = process.env.PORT;
  const port = !rawPort || rawPort === '0' ? 3003 : Number(rawPort);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('PORT must be an integer from 1 to 65535.');
  app.listen(port, '127.0.0.1', () => console.log(`DELTARQ dashboard listening on localhost:${port}`));
}
