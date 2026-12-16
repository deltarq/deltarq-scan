export const IAM_001 = {
  id: 'IAM-001',
  name: 'Unconditional wildcard IAM statement',
  severity: 'CRITICAL',
  description: 'A local IAM policy grants all actions on all resources in one unconditional Allow statement. Effective permissions depend on deployment and other controls.',
  impact: 'If deployed and effective, a compromised identity could access sensitive data, change infrastructure, or run up costs.',
  remediation: 'Limit actions and resources to what the workload requires. Review effective permissions before deploying the policy.',
  sopLink: 'https://docs.aws.amazon.com/IAM/latest/UserGuide/best-practices.html#grant-least-privilege',
};

export const IAM_002 = {
  id: 'IAM-002',
  name: 'Credential pattern in environment file',
  severity: 'HIGH',
  description: 'A local environment file contains a value that looks like a supported credential. Its validity was not checked.',
  impact: 'A usable credential copied or committed with the file could allow unauthorized access or chargeable API usage.',
  remediation: 'Confirm whether the value is live, revoke or rotate it if necessary, and provision secrets through a managed store or short-lived credentials.',
  sopLink: 'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
};

export const IAM_003 = {
  id: 'IAM-003',
  name: 'AWS root password without MFA',
  severity: 'HIGH',
  description: 'The verified account has a root password and IAM reports that root MFA is disabled.',
  impact: 'A stolen root password can put account ownership, workloads, and billing at risk.',
  remediation: 'Register MFA for root sign-in. For eligible AWS Organizations member accounts, review centralized root access and root credential removal.',
  sopLink: 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_root-user.html',
};
