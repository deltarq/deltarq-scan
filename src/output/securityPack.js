const escape = value => String(value).replace(/[&<>"']/g, char =>
  ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[char]);

const labels = {
  passed: 'Passed', failed: 'Findings', skipped: 'Skipped', inconclusive: 'Needs review',
};

function renderFinding(finding) {
  const url = new URL(finding.documentation);
  return `<article class="finding">
    <div class="finding-meta"><span class="severity">${escape(finding.severity)}</span> <span class="rule">${escape(finding.checkId)} · ${escape(finding.resource)}</span></div>
    <h3>${escape(finding.checkName)}</h3>
    <p class="explain">${escape(finding.explanation)}</p>
    <dl>
      <div><dt>Evidence</dt><dd>${escape(finding.evidence)}</dd></div>
      <div><dt>Potential impact</dt><dd>${escape(finding.businessImpact)}</dd></div>
      <div class="fix"><dt>Remediation</dt><dd>${escape(finding.remediation)}</dd></div>
    </dl>
    ${url.protocol === 'https:' ? `<a href="${escape(url.href)}" rel="noreferrer">Remediation reference ↗</a>` : ''}
  </article>`;
}

function renderComparison(comparison) {
  const outcome = {
    'no-regression': 'No increase in findings',
    regressed: 'New or increased findings',
    inconclusive: 'Reduced coverage',
  };
  const changes = comparison.changes.map(change =>
    `<li>${escape(change.checkId)} · ${escape(change.checkName)} (${escape(change.baselineCount)} → ${escape(change.currentCount)})</li>`).join('');
  return `<section><h2>Baseline comparison</h2><p>${escape(outcome[comparison.status])}</p>
    ${changes ? `<ul>${changes}</ul>` : ''}
    ${comparison.reducedCoverage.length ? `<p>Reduced coverage · ${escape(comparison.reducedCoverage.join(', '))}</p>` : ''}</section>`;
}

export function renderSecurityPack(report, { requestedAws = false, sample = false } = {}) {
  const scope = requestedAws ? 'Repository configuration and a requested AWS root MFA check' : 'Repository configuration';
  const counts = Object.entries(labels).map(([status, label]) =>
    `<div class="coverage-item ${status}"><dt>${label}</dt><dd>${escape(report.coverage[status])}</dd></div>`).join('');
  const findings = report.findings.map(renderFinding).join('');
  const checks = report.checks.map(check => `<tr>
    <th scope="row">${escape(check.checkName)}<small>${escape(check.checkId)} · ${escape(check.resource)}</small></th>
    <td><span class="pill ${escape(check.status)}">${escape(labels[check.status])}</span></td><td>${escape(check.evidence)}</td>
    </tr>`).join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <meta name="referrer" content="no-referrer">
  <meta name="robots" content="${sample ? 'index, follow' : 'noindex, nofollow'}">
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
  <title>${sample ? 'Sample Security Review Pack' : 'Security Review Pack'} | DELTARQ Scan</title>
  ${sample ? '<meta name="description" content="Example DELTARQ SCAN Security Review Pack with 11 named checks, coverage labels, findings, remediation steps, and scope limits. Generated from public demo fixtures.">\n  <link rel="canonical" href="https://deltarq.com/scanner/sample-security-pack">' : ''}
  <style>
    :root { color-scheme: light; --navy: #163248; --deep: #0e1c2a; --pink: #ef7dca; --pink-soft: #fce7f5; --pink-ink: #b8399b; --ink: #1f2d3a; --muted: #5b6a78; --line: #e6e9ee; --paper: #fff; --wash: #f6f8fa; --bad: #a5301d; --bad-bg: #fde8e2; --warn: #8a5a00; --warn-bg: #fdf1d6; --ok: #1c7c54; --ok-bg: #e4f4ec; }
    * { box-sizing: border-box; }
    body { margin: 0; background: #eef3f8; color: var(--ink); font: 1rem/1.6 system-ui, -apple-system, 'Segoe UI', sans-serif; -webkit-font-smoothing: antialiased; }
    main { max-width: 58rem; margin: 2rem auto; padding: clamp(1.2rem, 5vw, 3.5rem); background: var(--paper); border: 1px solid var(--line); border-radius: 1.5rem; box-shadow: 0 30px 70px -40px rgba(22,50,72,.35); }
    h1, h2, h3, p, dl { margin: 0 0 .65rem; }
    h1 { font-size: clamp(2rem, 6vw, 3.2rem); letter-spacing: -.05em; line-height: 1.03; color: var(--navy); margin: .85rem 0; }
    h2 { font-size: 1.35rem; letter-spacing: -.03em; color: var(--navy); }
    h3 { font-size: 1.08rem; letter-spacing: -.01em; color: var(--navy); }
    section { margin-top: 2.4rem; }
    header { border-bottom: 1px solid var(--line); padding-bottom: 1.6rem; }
    .brand { display: inline-flex; align-items: center; gap: .5rem; font-weight: 800; color: var(--navy); font-size: 1.05rem; letter-spacing: -.03em; }
    .brand span { font-size: .58rem; font-weight: 800; letter-spacing: .14em; text-transform: uppercase; color: var(--pink-ink); background: var(--pink-soft); border-radius: 999px; padding: .2rem .5rem; }
    .print-note { color: var(--muted); font-size: .85rem; }
    .scope, small { color: var(--muted); }
    .scope { font-size: .85rem; }
    .coverage { display: grid; grid-template-columns: repeat(4, 1fr); gap: .6rem; }
    .coverage-item { padding: .95rem; background: var(--wash); border: 1px solid var(--line); border-radius: .85rem; border-top: 3px solid var(--navy); }
    .coverage-item.failed { border-top-color: var(--bad); }
    .coverage-item.inconclusive { border-top-color: #d9a327; }
    .coverage-item.passed { border-top-color: var(--ok); }
    .coverage-item dt { font-size: .68rem; font-weight: 800; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); }
    .coverage-item dd { margin: .15rem 0 0; font-size: 1.6rem; font-weight: 800; letter-spacing: -.04em; color: var(--navy); }
    .finding { padding: 1.15rem; margin: .8rem 0; border: 1px solid var(--line); border-radius: 1rem; }
    .finding-meta { display: flex; flex-wrap: wrap; gap: .4rem; align-items: center; margin-bottom: .5rem; font-size: .78rem; color: var(--muted); }
    .severity { font-weight: 800; color: var(--bad); background: var(--bad-bg); border-radius: 999px; padding: .15rem .5rem; font-size: .64rem; letter-spacing: .06em; }
    .rule { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .72rem; background: var(--wash); border-radius: .4rem; padding: .18rem .45rem; }
    .explain { color: var(--muted); font-size: .92rem; }
    dt { font-size: .68rem; font-weight: 800; letter-spacing: .08em; text-transform: uppercase; color: var(--muted); }
    .finding dd { margin: .15rem 0 .55rem; font-size: .92rem; }
    .fix { background: #fdf3fa; border-left: 3px solid var(--pink); border-radius: 0 .6rem .6rem 0; padding: .55rem .75rem; }
    .fix dt { color: var(--pink-ink); }
    a { color: var(--pink-ink); font-weight: 700; text-underline-offset: .18em; font-size: .86rem; }
    table { width: 100%; border-collapse: collapse; font-size: .88rem; }
    td, th { padding: .65rem .55rem; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
    thead th { font-size: .68rem; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); background: var(--wash); }
    tbody th { font-weight: 700; color: var(--navy); }
    small { display: block; font-weight: 400; font-size: .76rem; margin-top: .15rem; }
    .pill { display: inline-block; font-size: .66rem; font-weight: 800; border-radius: 999px; padding: .18rem .5rem; background: var(--wash); white-space: nowrap; }
    .pill.failed { color: var(--bad); background: var(--bad-bg); }
    .pill.inconclusive { color: var(--warn); background: var(--warn-bg); }
    .pill.passed { color: var(--ok); background: var(--ok-bg); }
    @media (max-width: 40rem) { main { margin: 0; border-radius: 0; border: 0; } .coverage { grid-template-columns: repeat(2, 1fr); } }
    @media print {
      body, main { background: white; }
      main { max-width: unset; margin: 0; padding: 0; border: 0; box-shadow: none; }
      .print-note { display: none; }
      h2, h3 { break-after: avoid; }
      tr, .finding, .coverage { break-inside: avoid; }
      thead { display: table-header-group; }
    }
  </style>
</head>
<body>
<main>
  <header>
    <span class="brand">deltarq <span>Scan</span></span>
    <h1>${sample ? 'Sample Security Review Pack' : 'Security Review Pack'}</h1>
    ${sample ? '<p>Example generated from the public demo fixtures.</p>' : ''}
    <p class="scope">${escape(scope)} · <time datetime="${escape(report.generatedAt)}">${escape(report.generatedAt.slice(0, 10))} UTC</time></p>
    <p class="print-note">To save a PDF, use your browser’s Print menu. Turn off Headers and footers to keep local file paths out of the PDF.</p>
  </header>
  <section aria-labelledby="coverage-title">
    <h2 id="coverage-title">Coverage</h2>
    <dl class="coverage">${counts}</dl>
    <p>This snapshot covers the check results listed below. Skipped checks and checks needing review do not establish that a control passed. Compliance certification and runtime control testing are outside the scan scope.</p>
  </section>
  ${report.comparison ? renderComparison(report.comparison) : ''}
  <section aria-labelledby="findings-title">
    <h2 id="findings-title">Findings and remediation</h2>
    ${findings || '<p>No findings were recorded in the evaluated inputs. Review the check results for coverage gaps.</p>'}
  </section>
  <section aria-labelledby="checks-title">
    <h2 id="checks-title">Check results</h2>
    <p class="scope">Resource names are replaced with aliases specific to this run.</p>
    <table>
      <thead><tr><th scope="col">Check</th><th scope="col">Result</th><th scope="col">Evidence or reason</th></tr></thead>
      <tbody>${checks}</tbody>
    </table>
  </section>
</main>
</body>
</html>
`;
}
