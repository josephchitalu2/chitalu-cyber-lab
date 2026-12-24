"""Fail-closed static checks for common AWS IAM policy risks."""
import errno
import json
import os
import re
import stat
from pathlib import Path

PRIVESC_ACTIONS = {
    "iam:PassRole", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion",
    "iam:AttachUserPolicy", "iam:AttachRolePolicy", "iam:PutUserPolicy",
    "sts:AssumeRole",
}
MAX_POLICY_BYTES = 1024 * 1024


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON object key")
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError(f"invalid JSON constant: {value}")


def _error(filepath: Path, message: str) -> list[str]:
    return [f"[ERROR | Policy input] {filepath.name}: {message}"]


def _review(filepath: Path, statement_number: int, message: str) -> str:
    return (f"[REVIEW | Manual policy analysis] {filepath.name} "
            f"(Stmt #{statement_number}): {message}")


def _string_values(value, field_name: str) -> list[str]:
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, list) and value and all(isinstance(item, str) for item in value):
        values = value
    else:
        raise ValueError(f"{field_name} must be a string or a non-empty list of strings")
    if not values or any(not item or item != item.strip() for item in values):
        raise ValueError(f"{field_name} contains an empty or whitespace-padded value")
    return values



def _action_pattern_matches(action_pattern: str, target_action: str) -> bool:
    """Match IAM action patterns case-insensitively, supporting only '*' and '?'."""
    pattern = re.escape(action_pattern.casefold())
    pattern = pattern.replace(r"\*", ".*").replace(r"\?", ".")
    return re.fullmatch(pattern, target_action.casefold()) is not None


def _read_policy_bytes(filepath: Path) -> bytes:
    """Read one bounded regular file without following links or blocking on special files."""
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(filepath, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError("symbolic-link policy files are not accepted") from None
        raise
    try:
        before = os.fstat(descriptor)
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("policy input must be a regular file")
        if before.st_size > MAX_POLICY_BYTES:
            raise ValueError(f"policy exceeds the {MAX_POLICY_BYTES}-byte limit")

        chunks = []
        total = 0
        while total <= MAX_POLICY_BYTES:
            chunk = os.read(descriptor, min(1024 * 1024, MAX_POLICY_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)

        after = os.fstat(descriptor)
        before_identity = (
            before.st_dev, before.st_ino, before.st_size,
            before.st_mtime_ns, before.st_ctime_ns,
        )
        after_identity = (
            after.st_dev, after.st_ino, after.st_size,
            after.st_mtime_ns, after.st_ctime_ns,
        )
        if total > MAX_POLICY_BYTES:
            raise ValueError(f"policy exceeds the {MAX_POLICY_BYTES}-byte limit")
        if before_identity != after_identity or total != before.st_size:
            raise ValueError("policy file changed while it was being read")
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def audit_iam_policy(filepath: Path) -> list[str]:
    """Inspect a bounded IAM policy; invalid or unsupported shapes are never silently accepted."""
    filepath = Path(filepath)
    try:
        raw = _read_policy_bytes(filepath)
    except (OSError, ValueError) as error:
        return _error(filepath, f"could not safely read policy ({error})")
    try:
        document = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_invalid_constant,
        )
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError):
        return _error(filepath, "invalid UTF-8 JSON, duplicate key or non-standard JSON constant")

    if not isinstance(document, dict):
        return _error(filepath, "policy document must be a JSON object")
    statements = document.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        return _error(filepath, "Statement must be a non-empty object or list of objects")

    findings: list[str] = []
    for index, statement in enumerate(statements, start=1):
        if not isinstance(statement, dict):
            findings.append(_review(filepath, index, "statement is not an object; manual review required"))
            continue
        effect = statement.get("Effect")
        if not isinstance(effect, str) or effect not in {"Allow", "Deny"}:
            findings.append(_review(filepath, index, "Effect is missing or invalid; statement was not evaluated"))
            continue
        if effect == "Deny":
            continue
        if "NotAction" in statement or "NotResource" in statement:
            findings.append(_review(
                filepath, index,
                "NotAction/NotResource semantics are not evaluated by this starter analyser",
            ))
            continue
        try:
            actions = _string_values(statement.get("Action"), "Action")
            resources = _string_values(statement.get("Resource"), "Resource")
            condition = statement.get("Condition", {})
            if not isinstance(condition, dict):
                raise ValueError("Condition must be an object when supplied")
        except ValueError as error:
            findings.append(_review(filepath, index, f"{error}; statement was not evaluated"))
            continue

        # IAM supports both '*' (zero or more characters) and '?' (one
        # character) inside ARN segments. Checking only for a Resource value
        # exactly equal to '*' misses scoped-looking but still broad patterns.
        wildcard_resource = any(
            "*" in resource or "?" in resource for resource in resources
        )
        global_wildcard_resource = "*" in resources

        if "*" in actions and global_wildcard_resource:
            findings.append(
                f"[CRITICAL | CIS AWS 1.16] {filepath.name} (Stmt #{index}): "
                "Full wildcard administrator permissions ('Action': '*', 'Resource': '*')."
            )
        elif "*" in actions and wildcard_resource:
            findings.append(_review(
                filepath, index,
                "Action '*' targets a wildcard ARN resource scope; manually inspect "
                "the exact resources matched by this policy",
            ))

        for action in actions:
            # A global Action '*' has already been handled above. For other
            # patterns, match known sensitive actions case-insensitively.
            # AWS permits '*' and '?' inside action names, not just ':*'.
            matches_sensitive_action = action != "*" and any(
                _action_pattern_matches(action, sensitive_action)
                for sensitive_action in PRIVESC_ACTIONS
            )
            if matches_sensitive_action and wildcard_resource:
                if condition:
                    findings.append(_review(
                        filepath, index,
                        f"Sensitive permission pattern '{action}' targets a wildcard resource. "
                        "A Condition is present, but this analyser does not evaluate "
                        "whether it actually restricts the permission",
                    ))
                else:
                    findings.append(
                        f"[HIGH | CIS AWS 1.15] {filepath.name} (Stmt #{index}): "
                        f"Sensitive privilege-escalation permission pattern '{action}' "
                        "targets a wildcard resource without a Condition."
                    )
            elif action.casefold().endswith(":*") and wildcard_resource:
                findings.append(
                    f"[MEDIUM | Least-Privilege] {filepath.name} (Stmt #{index}): "
                    f"Wildcard service permission '{action}' targets a wildcard resource pattern."
                )
    return findings
