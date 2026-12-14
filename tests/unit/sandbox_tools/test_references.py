from pathlib import Path

import pytest

from attacksurf.sandbox_tools import references
from attacksurf.sandbox_tools.references import extract_binary_references, extract_references


def test_extract_references_normalizes_hosts_ips_origins_and_cloud_names(tmp_path: Path) -> None:
    (tmp_path / "app.env").write_text(
        'API="API.Acme.com."\n'
        "DB_HOST=db\n"
        'DSN="postgresql://user:opaque@db.internal:5432/customer"\n'
        'INTERNAL="http://[fd01::2]:8080/route"\n'
        'PUBLIC="https://user:opaque@api.acme.com:443/not-an-endpoint.net?x=private.example"\n'
        'PROXY="192.168.2.3"\n'
        'S3="s3://my-archive/path"\n'
        'GCS="gs://gcs_data"\n'
        'AZURE="https://teamdata.blob.core.windows.net/container/file"\n'
        'BAD="http://bad.com:99999/example.com"\n'
        'ZERO="http://localhost:0/health"\n',
        encoding="utf-8",
    )
    refs = extract_references(tmp_path, ["app.env"])
    assert {(r.host, r.scheme, r.port) for r in refs} == {
        ("api.acme.com", None, None),
        ("db", None, None),
        ("db.internal", None, None),
        ("fd01::2", "http", 8080),
        ("api.acme.com", "https", None),
        ("192.168.2.3", None, None),
        ("my-archive", "s3", None),
        ("gcs_data", "gs", None),
        ("teamdata.blob.core.windows.net", "https", None),
    }
    assert all(r.in_config for r in refs)


@pytest.mark.parametrize(
    "path",
    [
        "tests/run.py",
        "src/app.test.ts",
        "doc/index.html",
        "README.md",
        "package-lock.json",
        "uv.lock",
        "config/example.yml",
        "config/.env.example",
        "examples/app.py",
        "image.png",
    ],
)
def test_extract_references_skips_nonproduction_paths(tmp_path: Path, path: str) -> None:
    file = tmp_path / path
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text('URL="https://never.acme.com/path"', encoding="utf-8")
    assert not extract_references(tmp_path, [path])


def test_extract_references_is_capped_deduplicated_and_prefers_config(tmp_path: Path) -> None:
    refs = "\n".join(f'URL_{i}="https://api-{i}.acme.com"' for i in range(250))
    (tmp_path / "a.py").write_text(refs, encoding="utf-8")
    (tmp_path / "z.yml").write_text("host: api-0.acme.com\nbackup: db.internal", encoding="utf-8")
    result = extract_references(tmp_path, ["z.yml", "a.py", "z.yml"])
    assert len(result) == 100
    assert any(r.host == "db.internal" and r.in_config for r in result)
    assert len(set(result)) == 100


def test_extract_references_stops_at_the_total_byte_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first = 'URL="https://first.acme.com"'
    (tmp_path / "a.py").write_text(first, encoding="utf-8")
    (tmp_path / "b.py").write_text('URL="https://next.acme.com"', encoding="utf-8")
    monkeypatch.setattr(references, "_MAX_TOTAL_BYTES", len(first), raising=False)
    assert [r.host for r in extract_references(tmp_path, ["b.py", "a.py"])] == ["first.acme.com"]


def test_extract_references_does_not_export_detected_secret(tmp_path: Path) -> None:
    (tmp_path / "main.py").write_text(
        'URI="https://secret-marker.acme.com"\nSAFE="https://good.acme.com"', encoding="utf-8"
    )
    refs = extract_references(tmp_path, ["main.py"], secrets=("secret-marker",))
    assert [ref.host for ref in refs] == ["good.acme.com"]


def test_extract_binary_references_filters_noise_namespaces_and_prioritizes_config(
    tmp_path: Path,
) -> None:
    native_src = tmp_path / "native.txt"
    native_src.write_text(
        "\n".join(
            [
                "libc.so",
                "kernel32.dll",
                "com.android.vending.billing",
                "https://schemas.android.com/apk/res/android",
                "http://www.w3.org/2001/XMLSchema",
                "https://example.com/ignored",
                "https://secret-token.acme.com/v1",
                "https://api.acme.com/v2",
                "http://legacy.acme.com:8080/health",
                "10.20.30.40",
                ".".join(["0"] * 4),
                "255.255.255.255",
                "random.c",
            ]
        ),
        encoding="utf-8",
    )
    cfg_src = tmp_path / "config.txt"
    cfg_src.write_text(
        'API_HOST = "cfg.internal"\nBASE = "https://cfg.acme.com/app"\n', encoding="utf-8"
    )

    refs = extract_binary_references(
        [(native_src, False), (cfg_src, True)], secrets=("secret-token",)
    )
    assert {(r.host, r.scheme, r.port, r.in_config) for r in refs} == {
        ("cfg.internal", None, None, True),
        ("cfg.acme.com", "https", None, True),
        ("api.acme.com", "https", None, False),
        ("legacy.acme.com", "http", 8080, False),
        ("10.20.30.40", None, None, False),
    }


def test_extract_binary_references_caps_and_prefers_config(tmp_path: Path) -> None:
    native_src = tmp_path / "native.txt"
    native_src.write_text(
        "\n".join(f"https://n-{i}.acme.com/api" for i in range(150)), encoding="utf-8"
    )
    cfg_src = tmp_path / "config.txt"
    cfg_src.write_text('host = "priority.internal"', encoding="utf-8")

    refs = extract_binary_references([(native_src, False), (cfg_src, True)])
    assert len(refs) == 100
    assert any(r.host == "priority.internal" and r.in_config for r in refs)


def test_extract_binary_references_separates_standalone_host_and_ip_ports(
    tmp_path: Path,
) -> None:
    native_src = tmp_path / "native.txt"
    native_src.write_text(
        "\n".join(
            [
                "api.acme.com:8443",
                "10.20.30.40:8080",
                "[fd01::2]:8080",
                "fd01::3",
                "::1",
                "bad.acme.com:99999",
                "zero.acme.com:0",
            ]
        ),
        encoding="utf-8",
    )

    refs = extract_binary_references([(native_src, False)])
    assert {(r.host, r.scheme, r.port, r.in_config) for r in refs} == {
        ("api.acme.com", None, None, False),
        ("10.20.30.40", None, None, False),
        ("fd01::2", None, None, False),
        ("fd01::3", None, None, False),
        ("::1", None, None, False),
    }
