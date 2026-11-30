"""Unit tests for secret-finding material-change evidence digests (ADR 0027, ADR 0035)."""

from attacksurf.domain.findings import EvidenceKind
from attacksurf.domain.scanners import RawEvidence
from attacksurf.services.scan_results import _digest_json, _evidence_digest


def test_secret_evidence_digest_ignores_line_and_file_moves() -> None:
    ev1 = RawEvidence(
        kind=EvidenceKind.RAW,
        data={
            "secret_hash": "a" * 64,
            "preview": "AKIA…WXYZ",
            "gitleaks_rule": "aws-access-token",
            "occurrences": [{"path": "src/a.py", "line": 10, "test_path": False}],
            "occurrences_truncated": False,
            "test_only": False,
        },
    )
    ev2 = RawEvidence(
        kind=EvidenceKind.RAW,
        data={
            "secret_hash": "a" * 64,
            "preview": "AKIA…WXYZ",
            "gitleaks_rule": "aws-access-token",
            "occurrences": [
                {"path": "tests/fixtures/moved.py", "line": 99, "test_path": True},
                {"path": "src/b.py", "line": 12, "test_path": False},
            ],
            "occurrences_truncated": False,
            "test_only": False,
        },
    )

    assert _digest_json(dict(ev1.data)) == _digest_json(dict(ev2.data))
    assert _evidence_digest((ev1,)) == _evidence_digest((ev2,))


def test_secret_evidence_digest_changes_when_hash_or_rule_changes() -> None:
    base = {
        "secret_hash": "a" * 64,
        "preview": "AKIA…WXYZ",
        "gitleaks_rule": "aws-access-token",
        "occurrences": [{"path": "src/a.py", "line": 10, "test_path": False}],
    }
    other_hash = {**base, "secret_hash": "b" * 64}
    other_rule = {**base, "gitleaks_rule": "generic-api-key"}

    assert _digest_json(base) != _digest_json(other_hash)
    assert _digest_json(base) != _digest_json(other_rule)
