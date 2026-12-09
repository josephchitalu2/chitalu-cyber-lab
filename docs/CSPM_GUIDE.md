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
