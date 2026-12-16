export const GIT_001 = {
  id: 'GIT-001',
  name: 'Git environment file exposure',
  severity: 'MEDIUM',
  description: 'The root .env ignore check or the tracked and historical .env path check detected a configuration risk. File contents were not inspected by this check.',
  impact: 'An environment file added to Git can distribute usable secrets to clones, forks, or integrations.',
  remediation: 'Ignore environment files and keep templates free of secrets. If a tracked file contained usable credentials, revoke or rotate them and review repository history.',
  sopLink: 'https://docs.github.com/en/code-security/secret-scanning/about-secret-scanning',
};
