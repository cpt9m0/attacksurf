"""Pure domain rules for repository URLs, stored targets, and git refs (ADR 0017)."""

import pytest

from attacksurf.domain.assets import InvalidAssetValue
from attacksurf.domain.git_fetch import (
    ALLOWED_GIT_HOSTS,
    GitRepoTarget,
    is_valid_commit_sha,
    parse_repo_target,
    parse_repo_url,
    validate_git_ref,
)


def test_allowed_git_hosts_are_fixed_to_github_and_gitlab() -> None:
    assert frozenset({"github.com", "gitlab.com"}) == ALLOWED_GIT_HOSTS


@pytest.mark.parametrize(
    ("raw", "host", "path"),
    [
        ("https://github.com/acme/app", "github.com", "acme/app"),
        ("HTTPS://GitHub.com/Acme/App.git", "github.com", "Acme/App"),
        ("  https://gitlab.com/group/sub/repo/  ", "gitlab.com", "group/sub/repo"),
        ("https://gitlab.com/group/sub/repo.git", "gitlab.com", "group/sub/repo"),
    ],
)
def test_parse_repo_url_normalizes_and_rebuilds_smart_http_urls(
    raw: str, host: str, path: str
) -> None:
    target = parse_repo_url(raw)

    assert target == GitRepoTarget(host=host, path=path)
    assert target.canonical == f"{host}/{path}"
    assert target.base_url == f"https://{host}/{path}.git"
    assert target.info_refs_url == f"https://{host}/{path}.git/info/refs?service=git-upload-pack"
    assert target.upload_pack_url == f"https://{host}/{path}.git/git-upload-pack"
    assert parse_repo_target(target.canonical) == target


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "   ",
        "github.com/acme/app",
        "http://github.com/acme/app",
        "ssh://github.com/acme/app",
        "git://github.com/acme/app.git",
        "file:///etc/passwd",
        "ext::sh -c id",
        "git@github.com:acme/app.git",
        "https://user:secret@github.com/acme/app",
        "https://token@github.com/acme/app",
        "https://github.com:443/acme/app",
        "https://github.com:8443/acme/app",
        "https://github.com/acme/app?ref=main",
        "https://github.com/acme/app?",
        "https://github.com/acme/app#readme",
        "https://github.com/acme",
        "https://github.com/",
        "https://github.com/acme/../other",
        "https://github.com/./acme/app",
        "https://github.com/acme//app",
        "https://github.com/acme/app%2e",
        "https://github.com/acme/-app",
        "https://github.com/acme/app.git.git",
        "https://github.com/acme/app.GIT",
        "https://github.com/acme/app with space",
        "https://github.com/acme/app\n",
        "https://github.com\\acme\\app",
        "https://127.0.0.1/acme/app",
        "https://[::1]/acme/app",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/acme/app",
        "https://github.com/" + "/".join(f"s{i}" for i in range(25)),
    ],
)
def test_parse_repo_url_rejects_unsafe_or_malformed_urls(raw: str) -> None:
    with pytest.raises(InvalidAssetValue):
        parse_repo_url(raw)


def test_parse_repo_url_never_echoes_credentials() -> None:
    with pytest.raises(InvalidAssetValue) as exc_info:
        parse_repo_url("https://alice:top-secret-token@github.com/acme/app")

    assert "top-secret-token" not in str(exc_info.value)


@pytest.mark.parametrize(
    "stored",
    [
        "",
        "upload/my-archive",
        "https://github.com/acme/app",
        "github.com/acme/app.git",
        "github.com/acme/app/",
        "GitHub.com/acme/app",
        "github.com/acme/../app",
        "github.com/./acme/app",
        "github.com/acme/app?x=1",
        "github.com/acme/app#frag",
        "user@github.com/acme/app",
        "github.com:443/acme/app",
        "github.com\\acme\\app",
    ],
)
def test_parse_repo_target_rejects_non_canonical_or_upload_values(stored: str) -> None:
    with pytest.raises(InvalidAssetValue):
        parse_repo_target(stored)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, None),
        ("", None),
        ("   ", None),
        ("HEAD", "HEAD"),
        ("refs/heads/main", "refs/heads/main"),
        ("  refs/tags/v1.2.3  ", "refs/tags/v1.2.3"),
        ("refs/heads/feature/sub-branch_1", "refs/heads/feature/sub-branch_1"),
    ],
)
def test_validate_git_ref_accepts_safe_exact_refs(raw: str | None, expected: str | None) -> None:
    assert validate_git_ref(raw) == expected


@pytest.mark.parametrize(
    "raw",
    [
        "main",
        "refs/",
        "refs/heads",
        "refs/heads/",
        "refs/heads/a..b",
        "refs/heads/a//b",
        "refs/heads/.hidden",
        "refs/heads/end.",
        "refs/heads/main.lock",
        "refs/heads/a@{0}",
        "refs/heads/bad space",
        "refs/heads/bad~1",
        "refs/heads/bad^1",
        "refs/heads/bad:1",
        "refs/heads/bad?1",
        "refs/heads/bad*1",
        "refs/heads/bad[1",
        "refs/heads/bad\\1",
        "refs/heads/café",
        "refs/heads/" + "a" * 260,
    ],
)
def test_validate_git_ref_rejects_unsafe_refs(raw: str) -> None:
    with pytest.raises(InvalidAssetValue):
        validate_git_ref(raw)


def test_is_valid_commit_sha() -> None:
    assert is_valid_commit_sha("a" * 40)
    assert is_valid_commit_sha("0123456789abcdef" * 4)
    assert not is_valid_commit_sha("0" * 40)
    assert not is_valid_commit_sha("A" * 40)
    assert not is_valid_commit_sha("a" * 39)
    assert not is_valid_commit_sha("g" * 40)
