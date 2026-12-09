"""Unit tests for `services.repo_verification.parse_verify_output` (#89)."""

import json

import pytest

from attacksurf.domain.sandbox import SandboxResult
from attacksurf.domain.scanners import ScannerError
from attacksurf.services.repo_verification import MAX_VERIFY_STDOUT_BYTES, parse_verify_output

_SHA = "a" * 40


def _result(payload: object, *, exit_code: int = 0) -> SandboxResult:
    raw = json.dumps(payload).encode("utf-8") if not isinstance(payload, bytes) else payload
    return SandboxResult(exit_code=exit_code, stdout=raw)


def test_parse_verify_output_accepts_valid_payload() -> None:
    payload = parse_verify_output(
        _result(
            {
                "version": 1,
                "status": "ok",
                "head_commit": _SHA,
                "present": True,
                "oversized": False,
                "lines": ["attacksurf-verification=tok123"],
            }
        )
    )

    assert payload.head_commit == _SHA
    assert payload.present is True
    assert payload.oversized is False
    assert payload.lines == ("attacksurf-verification=tok123",)


def test_parse_verify_output_rejects_timeout_and_oversized_stdout() -> None:
    with pytest.raises(ScannerError, match="timed out"):
        parse_verify_output(SandboxResult(exit_code=None, stdout=b"", timed_out=True))

    with pytest.raises(ScannerError, match="size limit"):
        parse_verify_output(SandboxResult(exit_code=0, stdout=b"{}", output_exceeded=True))

    with pytest.raises(ScannerError, match="size limit"):
        parse_verify_output(SandboxResult(exit_code=0, stdout=b"x" * (MAX_VERIFY_STDOUT_BYTES + 1)))


def test_parse_verify_output_maps_rejected_and_error_reasons() -> None:
    with pytest.raises(ScannerError, match="corrupt_archive"):
        parse_verify_output(
            _result({"version": 1, "status": "rejected", "reason": "corrupt_archive"}, exit_code=3)
        )

    with pytest.raises(ScannerError, match="io_error"):
        parse_verify_output(
            _result({"version": 1, "status": "error", "reason": "io_error"}, exit_code=4)
        )


@pytest.mark.parametrize(
    ("raw", "exit_code"),
    [
        (b"not-json", 0),
        (b'{"status": "ok", "status": "ok"}', 0),
        (b"[]", 0),
        (
            json.dumps(
                {
                    "version": 1,
                    "status": "ok",
                    "head_commit": "bad",
                    "present": False,
                    "oversized": False,
                    "lines": [],
                }
            ).encode(),
            0,
        ),
        (
            json.dumps(
                {
                    "version": 1,
                    "status": "ok",
                    "head_commit": _SHA,
                    "present": True,
                    "oversized": False,
                    "lines": [""],
                }
            ).encode(),
            0,
        ),
        (
            json.dumps(
                {
                    "version": 1,
                    "status": "ok",
                    "head_commit": _SHA,
                    "present": True,
                    "oversized": False,
                    "lines": [],
                    "extra": 1,
                }
            ).encode(),
            0,
        ),
        (
            json.dumps({"version": 1, "status": "rejected", "reason": "unknown_reason"}).encode(),
            3,
        ),
        (
            json.dumps(
                {
                    "version": 1,
                    "status": "ok",
                    "head_commit": _SHA,
                    "present": False,
                    "oversized": False,
                    "lines": [],
                }
            ).encode(),
            3,
        ),
    ],
)
def test_parse_verify_output_rejects_malformed_or_mismatched_results(
    raw: bytes, exit_code: int
) -> None:
    with pytest.raises(ScannerError, match="invalid result"):
        parse_verify_output(SandboxResult(exit_code=exit_code, stdout=raw))
