# European engineering baseline — scope and evidence

This repository uses selected European legal and technical materials as engineering
references. It is a student portfolio project, not a legal applicability assessment,
certification, conformity assessment or compliance attestation.

## References and limits

- **GDPR Article 25:** apply privacy by design/default when personal-data processing
  is within GDPR scope. Use synthetic data by default; minimise fields, access and
  retention; keep real evidence out of public Git.
- **NIS2 Directive and Implementing Regulation (EU) 2024/2690:** use risk assessment,
  incident handling, supply-chain security, secure development, vulnerability
  management and effectiveness testing as relevant design prompts. Legal duties
  depend on entity/sector scope and national transposition; a security tool does
  not make its developer an in-scope entity.
- **Cyber Resilience Act (EU) 2024/2847:** use secure-by-design, vulnerability
  handling and product lifecycle support as product-engineering prompts where
  relevant. Reporting obligations began on 11 September 2026; main obligations
  apply from 11 December 2027. Product/manufacturer status and exclusions require
  separate analysis.
- **ENISA June 2025 NIS2 technical implementation guidance:** non-binding guidance
  for relevant in-scope entities; useful for risk, supply-chain, testing and
  vulnerability-management procedures.
- **GitHub Actions secure-use guidance:** prefer full-length action commit SHAs,
  review third-party action source and grant only job-level permissions needed.

## Repository execution controls

1. Synthetic fixtures only unless the data owner has expressly authorised a test.
2. No credentials, personal records, malware samples or private evidence in Git.
3. Validate inputs, reject unsupported policy shapes, set hard limits and test errors.
4. Give CI read-only permissions by default; move write access to the smallest job
   and branch that requires it.
5. Review dependencies and workflow actions; record the exact tested commit.
6. Maintain a vulnerability disclosure route and document known limits.
7. Keep security findings reproducible and separate observations from conclusions.

Passing tests proves only the behaviours the tests cover. It does not prove security
of cloud accounts, production environments, VM containment or legal compliance.
