# Cloud Security Posture Management (CSPM) Guide

`cspm/` provides both static Infrastructure-as-Code auditing and live LocalStack AWS API auditing.

## Static Auditing

Audit Terraform (`.tf`), IAM policies (`.json`), and Dockerfiles against CIS benchmarks:

    python3 main.py cloud-audit cspm/lab_targets
    python3 main.py cloud-audit cspm/hardened_targets

- `cspm/iac_auditor.py` — Terraform and Dockerfile misconfiguration checks
- `cspm/iam_analyzer.py` — IAM policy privilege and wildcard permission checks
- `cspm/lab_targets/` — intentionally vulnerable baseline targets
- `cspm/hardened_targets/` — remediated reference configurations

## Live LocalStack API Auditing

Start the local AWS emulator (S3, IAM, EC2), probe resources, and export findings:

    docker compose -f cspm/docker-compose.localstack.yml up -d
    python3 main.py aws-live-audit
    python3 main.py risk-report
    python3 main.py ship-elk

Supporting scripts: `cspm/seed_localstack.py`, `cspm/localstack_probe.py`, and `cspm/auto_remediate.py`.


## IAM policy input safety and coverage

The IAM analyser reads at most 1 MiB and validates UTF-8 JSON, duplicate object
keys, the top-level document, the Statement collection, statement objects,
Effect, Action, Resource and Condition types. Invalid or incomplete statement
shapes produce explicit review/error findings and are not silently treated as
safe. `NotAction` and `NotResource` require set-complement evaluation; this
starter reports them for manual review rather than implying full coverage.

Resource wildcards are detected when `*` or `?` appears anywhere in a
resource value, including inside an ARN segment. Action patterns are also checked
against the known sensitive-permission list using AWS's case-insensitive action
matching and the supported `*` and `?` wildcards; for example, patterns such as
`iam:Pass*` are not treated as harmless unknown strings. This remains a narrow
heuristic, not a complete action catalogue or policy evaluator. A non-empty `Condition`
does not automatically suppress a sensitive-permission finding: this analyser
does not evaluate condition semantics, so those cases are reported for manual
review instead of being treated as safe.

The checks are heuristic and intentionally narrow. They are not an AWS policy
simulator, an exhaustive IAM authorisation evaluator or a CIS certification.
Review effective permissions with AWS's current policy evaluation tools before
deployment. Test using the fictional policies under `cspm/lab_targets/` and
`cspm/hardened_targets/`; do not scan an AWS account without its owner's
explicit permission.
