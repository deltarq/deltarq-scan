export const DB_001 = {
  id: 'DB-001',
  name: 'PostgreSQL TLS explicitly disabled',
  severity: 'HIGH',
  description: 'Inspected PostgreSQL settings explicitly disable TLS. Runtime overrides and network reachability were not verified.',
  impact: 'If used across a network, plaintext database traffic may expose credentials or customer data to parties with network access.',
  remediation: 'Configure the client to verify the server certificate and hostname, usually with sslmode=verify-full and a trusted CA.',
  sopLink: 'https://www.postgresql.org/docs/current/libpq-ssl.html',
};

export const DB_002 = {
  id: 'DB-002',
  name: 'Effective connection pool limit review',
  severity: 'MEDIUM',
  sopLink: 'https://node-postgres.com/apis/pool',
};
