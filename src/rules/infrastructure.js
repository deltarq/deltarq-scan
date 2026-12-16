export const INFRA_001 = {
  id: 'INFRA-001',
  name: 'Explicit root user in the final Docker stage',
  severity: 'HIGH',
  description: 'The Dockerfile explicitly configures the final stage to run as root.',
  impact: 'A compromised process can perform privileged operations inside the container, increasing the impact of writable mounts or permissive runtime settings.',
  remediation: 'Create a least-privileged runtime user and select its nonzero UID with USER in the final stage.',
  sopLink: 'https://docs.docker.com/build/building/best-practices/#user',
};

export const INFRA_002 = {
  id: 'INFRA-002',
  name: 'Database port published on all interfaces',
  severity: 'HIGH',
  description: 'Compose publishes a common database port with a wildcard or default host binding. The Docker host configuration and firewalls determine actual reachability.',
  impact: 'Systems able to reach the Docker host may gain a direct network route to the published service.',
  remediation: 'Remove host publication for internal-only services or explicitly bind to a permitted interface and enforce network controls.',
  sopLink: 'https://docs.docker.com/reference/compose-file/services/#ports',
};

export const INFRA_003 = {
  id: 'INFRA-003',
  name: 'Missing JavaScript dependency lockfile',
  severity: 'MEDIUM',
  description: 'The root package manifest has no recognized package manager lockfile.',
  impact: 'Builds may resolve different dependencies over time, making rollbacks and dependency investigations harder.',
  remediation: 'Generate and commit the lockfile for the package manager used in CI and use its frozen install command.',
  sopLink: 'https://docs.npmjs.com/cli/configuring-npm/package-lock-json',
};

export const INFRA_004 = {
  id: 'INFRA-004',
  name: 'Privileged pull request workflow review',
  severity: 'HIGH',
  sopLink: 'https://docs.github.com/en/actions/reference/security/secure-use',
};
