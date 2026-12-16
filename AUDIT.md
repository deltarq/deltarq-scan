# Repository audit before implementation

| Area | Observed baseline |
| --- | --- |
| Architecture | ESM Node.js CLI orchestrates file, IAM, database, and Git modules. Weighted rule aggregation and metadata export feed an optional Express and Supabase dashboard served with static HTML on Vercel. Vitest has two suites. |
| AWS scope | IAM-001 searches IAM-like JSON filenames and selected YAML templates for wildcard actions and resources. YAML searches unstructured text. AWS credential-file presence is checked, but no AWS requests are made. Root MFA, IAM-user drift, and CloudTrail checks are stubs. |
| Other checks | Local checks cover Docker, Compose, environment credentials, TLS, pool settings, lockfiles, GitHub workflow triggers, logging hints, and Git. Several results treat heuristics as confirmed runtime exposure. Git searches commit messages for keywords and misses tracked secrets without those keywords. |
| Authentication | Local scans need filesystem read access and Git for repository queries; no AWS authorization is needed for local checks. Hosted uploads and report lookups accept unauthenticated requests. Supabase accepts an anon key or a broad service-role key. |
| Reliability | The CLI ignores unknown arguments, silently drops read and parse errors, has no upload deadline, and interprets unevaluated checks as clean. API database write errors can be treated as successful temporary saves. AWS denial and timeout handling are absent. |
| Dependencies and artifacts | Node.js 18 is advertised despite higher requirements in locked dependencies. Several frontend packages are unused by the static pages. The lockfile is tracked. Installed modules, caches, and build outputs are untracked. The root and public PNG logos are identical. |
| Privacy and security | Shared JSON omits raw finding details, but the API accepts arbitrary finding objects and can return entire stored rows. The original RLS read policy allows broad scan reads, the setup script drops tables, and contact submissions can be logged locally. Hosted reports use a shareable URL and third-party frontend resources. |
| Reporting | The CLI produces a color terminal summary and metadata-only JSON. The dashboard renders a report from uploaded rule IDs with additional marketing copy. Per-resource evidence, evaluation status, and downloadable reports are absent. |

Priority was to make scan evidence and coverage trustworthy, validate configuration, and preserve a local reporting path independent of hosted infrastructure.
