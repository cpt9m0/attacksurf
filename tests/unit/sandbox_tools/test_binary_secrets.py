"""Unit tests for `sandbox_tools/binary_secrets.py` wrapper (#103)."""

import hashlib
import json
import struct
from pathlib import Path

import pytest

from attacksurf.sandbox_tools import binary_secrets
from tests.unit.sandbox_tools.test_secrets import _write_fake_gitleaks


def _minimal_elf(rodata: bytes) -> bytes:
    shstrtab = b"\x00.rodata\x00.shstrtab\x00"
    ehdr_size = 64
    buf = bytearray(ehdr_size)
    ro_off = len(buf)
    buf.extend(rodata)
    shstr_off = len(buf)
    buf.extend(shstrtab)
    shoff = len(buf)
    shdr = struct.Struct("<IIQQQQIIQQ")
    buf.extend(shdr.pack(0, 0, 0, 0, 0, 0, 0, 0, 1, 0))
    buf.extend(shdr.pack(1, 1, 0, 0, ro_off, len(rodata), 0, 0, 1, 0))
    buf.extend(shdr.pack(9, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0))
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        b"\x7fELF\x02\x01\x01" + bytes(9),
        2,
        0x3E,
        1,
        0,
        0,
        shoff,
        0,
        ehdr_size,
        0,
        0,
        shdr.size,
        3,
        2,
    )
    return bytes(buf)


def test_scan_binary_runs_gitleaks_redacts_secrets_and_cleans_scratch(tmp_path: Path) -> None:
    fake_aws = "AKIA" + "TESTKEY123456789"
    rodata = (
        f"{fake_aws}\x00"
        f"https://{fake_aws}.acme.com/v1\x00"
        "https://api.acme.com/v1\x00"
        "http://10.0.0.5:8080/internal\x00"
    ).encode("ascii")
    binary = tmp_path / "app.elf"
    binary.write_bytes(_minimal_elf(rodata))
    scratch = tmp_path / "scratch"
    invocation = tmp_path / "gitleaks_call.json"
    cfg = tmp_path / "gitleaks.toml"
    ign = tmp_path / "gitleaksignore"
    cfg.write_text("", encoding="utf-8")
    ign.write_text("", encoding="utf-8")

    fake_gl = _write_fake_gitleaks(
        tmp_path,
        record_invocation_to=invocation,
        report_payload=[
            {
                "RuleID": "aws-access-token",
                "Secret": fake_aws,
                "File": str(scratch / "extracted" / "s0000.txt"),
                "StartLine": 1,
            }
        ],
    )

    code, payload = binary_secrets.scan_binary(
        binary,
        scratch_dir=scratch,
        gitleaks_bin=fake_gl,
        config_path=cfg,
        ignore_path=ign,
    )

    assert code == 0
    assert payload["version"] == 1
    assert payload["status"] == "ok"
    assert payload["format"] == "elf"
    assert payload["extraction"]["sources_scanned"] >= 1
    assert len(payload["findings"]) == 1
    finding = payload["findings"][0]
    assert finding == {
        "rule": "aws-access-token",
        "source": ".rodata",
        "encoding": "ascii",
        "preview": f"{fake_aws[:4]}…{fake_aws[-4:]}",
        "sha256": hashlib.sha256(fake_aws.encode("utf-8")).hexdigest(),
    }
    serialized = json.dumps(payload)
    assert fake_aws not in serialized
    assert {(r["host"], r["scheme"], r["port"]) for r in payload["references"]} == {
        ("api.acme.com", "https", None),
        ("10.0.0.5", "http", 8080),
    }

    call = json.loads(invocation.read_text(encoding="utf-8"))
    assert "--ignore-gitleaks-allow" in call["args"]
    assert call["args"][0] == "dir"
    assert call["env"]["HOME"] == str(scratch)
    assert not (scratch / "extracted").exists()
    assert not (scratch / "report.json").exists()


def test_scan_binary_redacts_secret_inside_source_name(tmp_path: Path) -> None:
    secret = "tok_" + "X" * 20
    elf = _minimal_elf(b"https://api.acme.com\x00")
    # Inject secret directly into section name inside shstrtab
    patched = elf.replace(b".rodata", secret[:7].encode("ascii"), 1)
    # Use a cleaner test: full secret in section name
    rodata = b"https://api.acme.com\x00"
    shstrtab = b"\x00" + secret.encode("ascii") + b"\x00.shstrtab\x00"
    ehdr_size = 64
    buf = bytearray(ehdr_size)
    ro_off = len(buf)
    buf.extend(rodata)
    shstr_off = len(buf)
    buf.extend(shstrtab)
    shoff = len(buf)
    shdr = struct.Struct("<IIQQQQIIQQ")
    buf.extend(shdr.pack(0, 0, 0, 0, 0, 0, 0, 0, 1, 0))
    buf.extend(shdr.pack(1, 1, 0, 0, ro_off, len(rodata), 0, 0, 1, 0))
    buf.extend(shdr.pack(1 + len(secret) + 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0))
    struct.pack_into(
        "<16sHHIQQQIHHHHHH",
        buf,
        0,
        b"\x7fELF\x02\x01\x01" + bytes(9),
        2,
        0x3E,
        1,
        0,
        0,
        shoff,
        0,
        ehdr_size,
        0,
        0,
        shdr.size,
        3,
        2,
    )
    del patched
    binary = tmp_path / "secname.elf"
    binary.write_bytes(bytes(buf))
    scratch = tmp_path / "scratch"
    fake_gl = _write_fake_gitleaks(
        tmp_path,
        report_payload=[
            {
                "RuleID": "generic-api-key",
                "Secret": secret,
                "File": str(scratch / "extracted" / "s0000.txt"),
                "StartLine": 1,
            }
        ],
    )
    code, payload = binary_secrets.scan_binary(binary, scratch_dir=scratch, gitleaks_bin=fake_gl)
    assert code == 0
    assert secret not in json.dumps(payload)
    assert payload["findings"][0]["source"] == f"{secret[:4]}…{secret[-4:]}"


def test_scan_binary_maps_rejection_and_error_outcomes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bad = tmp_path / "text.txt"
    bad.write_text("not a binary\n", encoding="utf-8")
    code, payload = binary_secrets.scan_binary(bad, scratch_dir=tmp_path / "scratch1")
    assert (code, payload) == (
        3,
        {"version": 1, "status": "rejected", "reason": "unsupported_format"},
    )

    elf = tmp_path / "app.elf"
    elf.write_bytes(_minimal_elf(b"https://api.acme.com\x00"))
    failing_gl = _write_fake_gitleaks(tmp_path, exit_code=2)
    code2, payload2 = binary_secrets.scan_binary(
        elf, scratch_dir=tmp_path / "scratch2", gitleaks_bin=failing_gl
    )
    assert (code2, payload2) == (4, {"version": 1, "status": "error", "reason": "tool_failed"})

    bad_report_gl = _write_fake_gitleaks(tmp_path, raw_report_text="{not json")
    code3, payload3 = binary_secrets.scan_binary(
        elf, scratch_dir=tmp_path / "scratch3", gitleaks_bin=bad_report_gl
    )
    assert (code3, payload3) == (4, {"version": 1, "status": "error", "reason": "invalid_report"})

    monkeypatch.setattr(binary_secrets, "MAX_OUTPUT_BYTES", 32)
    ok_gl = _write_fake_gitleaks(tmp_path, report_payload=[])
    code4, payload4 = binary_secrets.scan_binary(
        elf, scratch_dir=tmp_path / "scratch4", gitleaks_bin=ok_gl
    )
    assert (code4, payload4) == (
        3,
        {"version": 1, "status": "rejected", "reason": "output_too_large"},
    )
