import json
import os
import tempfile
import unittest
from pathlib import Path
from risk.scorer import calculate_risk_score
from cspm.iam_analyzer import audit_iam_policy, MAX_POLICY_BYTES
from cspm.iac_auditor import audit_terraform, audit_dockerfile, run_cspm_audit


class TestSecurityEngines(unittest.TestCase):
    def test_risk_scoring_critical_threshold(self):
        score, severity, sla = calculate_risk_score(port=5432, criticality=5, active_kev_count=10)
        self.assertEqual(score, 20)
        self.assertEqual(severity, "CRITICAL")
        self.assertEqual(sla, "24 Hours")

    def test_cspm_lab_targets_detection(self):
        iam_findings = audit_iam_policy(Path("cspm/lab_targets/ci_deploy_iam_policy.json"))
        tf_findings = audit_terraform(Path("cspm/lab_targets/prod_vpc_s3.tf"))
        docker_findings = audit_dockerfile(Path("cspm/lab_targets/Dockerfile"))
        self.assertGreaterEqual(len(iam_findings), 2)
        self.assertGreaterEqual(len(tf_findings), 3)
        self.assertGreaterEqual(len(docker_findings), 3)

    def test_cspm_hardened_targets_zero_findings(self):
        self.assertEqual(run_cspm_audit("cspm/hardened_targets"), 0)

    def test_iam_policy_malformed_shapes_fail_closed(self):
        documents = [
            "[]", '{"Statement": [null]}',
            '{"Statement": [{"Effect": "Allow", "Action": null, "Resource": "*"}]}',
            '{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*", "Condition": []}]}',
            '{"Statement": [{"Effect": ["Allow"], "Action": "*", "Resource": "*"}]}',
            '{"Statement": [{"Effect": "Maybe", "Action": "*", "Resource": "*"}]}',
            '{"Statement": [{"Effect": "Allow", "Action": "*"}]}',
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "invalid-policy.json"
            for document in documents:
                with self.subTest(document=document):
                    path.write_text(document, encoding="utf-8")
                    findings = audit_iam_policy(path)
                    self.assertTrue(findings)
                    self.assertTrue(any(x.startswith(("[REVIEW |", "[ERROR |")) for x in findings))

    def test_iam_policy_rejects_duplicate_json_keys(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "duplicate.json"
            path.write_text(
                '{"Statement":{"Effect":"Allow","Action":"*","Action":"s3:GetObject","Resource":"*"}}',
                encoding="utf-8",
            )
            findings = audit_iam_policy(path)
            self.assertEqual(len(findings), 1)
            self.assertTrue(findings[0].startswith("[ERROR |"))

    def test_iam_policy_flags_unanalysed_notaction_explicitly(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "not-action.json"
            path.write_text(json.dumps({"Statement": {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}}))
            findings = audit_iam_policy(path)
            self.assertEqual(len(findings), 1)
            self.assertTrue(findings[0].startswith("[REVIEW |"))
            self.assertIn("NotAction/NotResource", findings[0])

    def test_iam_policy_detects_wildcards_inside_resource_arns(self):
        documents = [
            {
                "Statement": {
                    "Effect": "Allow",
                    "Action": "iam:PassRole",
                    "Resource": "arn:aws:iam::123456789012:role/service-*",
                }
            },
            {
                "Statement": {
                    "Effect": "Allow",
                    "Action": "iam:PassRole",
                    "Resource": "arn:aws:iam::123456789012:role/service-?",
                }
            },
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "wildcard-arn.json"
            for document in documents:
                with self.subTest(resource=document["Statement"]["Resource"]):
                    path.write_text(json.dumps(document), encoding="utf-8")
                    findings = audit_iam_policy(path)
                    self.assertTrue(any(x.startswith("[HIGH |") for x in findings))


    def test_iam_policy_service_wildcard_is_case_insensitive(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "service-wildcard.json"
            for action in ("s3:*", "S3:*"):
                with self.subTest(action=action):
                    document = {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": action,
                            "Resource": "arn:aws:s3:::example-bucket/*",
                        }
                    }
                    path.write_text(json.dumps(document), encoding="utf-8")
                    findings = audit_iam_policy(path)
                    self.assertTrue(any(x.startswith("[MEDIUM |") for x in findings))


    def test_iam_policy_matches_wildcarded_and_case_insensitive_actions(self):
        action_values = ["iam:Pass*", "iam:Pass?ole", "IAM:PASSROLE"]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "wildcard-action.json"
            for action in action_values:
                with self.subTest(action=action):
                    document = {
                        "Statement": {
                            "Effect": "Allow",
                            "Action": action,
                            "Resource": "arn:aws:iam::123456789012:role/*",
                        }
                    }
                    path.write_text(json.dumps(document), encoding="utf-8")
                    findings = audit_iam_policy(path)
                    self.assertTrue(any(x.startswith("[HIGH |") for x in findings))


    def test_iam_policy_condition_does_not_silence_sensitive_permission(self):
        document = {
            "Statement": {
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": "arn:aws:iam::123456789012:role/*",
                "Condition": {
                    "StringEquals": {
                        "iam:PassedToService": "ec2.amazonaws.com"
                    }
                },
            }
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "condition-review.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            findings = audit_iam_policy(path)
            self.assertEqual(len(findings), 1)
            self.assertTrue(findings[0].startswith("[REVIEW |"))
            self.assertIn("does not evaluate", findings[0])

    def test_iam_policy_narrow_resource_does_not_trigger_wildcard_finding(self):
        document = {
            "Statement": {
                "Effect": "Allow",
                "Action": "iam:PassRole",
                "Resource": "arn:aws:iam::123456789012:role/specific-service-role",
            }
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "narrow-resource.json"
            path.write_text(json.dumps(document), encoding="utf-8")
            self.assertEqual(audit_iam_policy(path), [])

    def test_iam_policy_file_size_is_bounded(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.json"
            path.write_bytes(b" " * (MAX_POLICY_BYTES + 1))
            self.assertIn("byte limit", audit_iam_policy(path)[0])

    def test_iam_policy_rejects_symlink_without_reading_target(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "real.json"
            target.write_text('{"Statement":{"Effect":"Allow","Action":"*","Resource":"*"}}')
            link = root / "link.json"
            try:
                link.symlink_to(target)
            except (OSError, NotImplementedError):
                self.skipTest("symlinks unavailable")
            findings = audit_iam_policy(link)
            self.assertTrue(findings)
            self.assertIn("symbolic-link", findings[0])

    def test_iam_policy_rejects_fifo_without_blocking(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("named pipes unavailable")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "policy.fifo"
            os.mkfifo(path)
            findings = audit_iam_policy(path)
            self.assertTrue(findings)
            self.assertIn("regular file", findings[0])

    def test_iam_policy_rejects_file_changed_during_read(self):
        from unittest.mock import patch

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "changing.json"
            path.write_text('{"Statement":{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}}')
            real_read = os.read
            changed = False

            def mutate_after_read(descriptor, size):
                nonlocal changed
                data = real_read(descriptor, size)
                if not changed:
                    changed = True
                    path.write_text('{"Statement":{"Effect":"Deny","Action":"*","Resource":"*"}}')
                return data

            with patch("cspm.iam_analyzer.os.read", side_effect=mutate_after_read):
                findings = audit_iam_policy(path)
            self.assertTrue(findings)
            self.assertIn("changed while it was being read", findings[0])


if __name__ == "__main__":
    unittest.main()
