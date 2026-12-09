"""Pure helpers of the repositories UI (#97): categories, sources, revisions, blob links."""

import pytest

from attacksurf.services.repo_views import (
    FindingCategory,
    RepoSource,
    Revision,
    _occurrences,
    blob_url,
    finding_category,
    repo_revision,
    repo_source,
)

COMMIT = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b"
SNAPSHOT = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"


@pytest.mark.parametrize(
    ("rule_id", "category"),
    [
        ("code.secrets.aws_access_key", FindingCategory.SECRETS),
        ("code.secrets.other", FindingCategory.SECRETS),
        ("code.deps.vulnerable", FindingCategory.DEPENDENCIES),
        ("code.sast.sql_injection", FindingCategory.SAST),
        ("code.ci.pull_request_target", FindingCategory.CICD),
        ("code.docker.latest_base", FindingCategory.CICD),
        ("code.iac.public_bucket", FindingCategory.CICD),
        ("code.unexpected.something", FindingCategory.OTHER),
        ("dns.email.dmarc_missing", FindingCategory.OTHER),
        ("code.secrets", FindingCategory.OTHER),
    ],
)
def test_finding_category_groups_by_code_family(rule_id: str, category: FindingCategory) -> None:
    assert finding_category(rule_id) is category


@pytest.mark.parametrize(
    ("value", "source"),
    [
        ("upload/my-app", RepoSource.UPLOAD),
        ("github.com/acme/app", RepoSource.GITHUB),
        ("gitlab.com/acme/app", RepoSource.CLONE),
        ("ghe.example.com/acme/app", RepoSource.CLONE),
    ],
)
def test_repo_source_derives_from_the_normalized_value(value: str, source: RepoSource) -> None:
    assert repo_source(value) is source


def test_repo_revision_names_a_snapshot_and_a_commit() -> None:
    snapshot = repo_revision(SNAPSHOT)
    commit = repo_revision(COMMIT)

    assert snapshot == Revision("snapshot", f"Snapshot {SNAPSHOT[:12]}", SNAPSHOT[:12], SNAPSHOT)
    assert commit == Revision("commit", f"Commit {COMMIT[:12]}", COMMIT[:12], COMMIT)
    assert repo_revision(None) is None
    assert repo_revision("") is None
    assert repo_revision(42) is None


def test_repo_revision_keeps_an_unknown_format_as_a_plain_revision() -> None:
    revision = repo_revision("main-tarball-v3")

    assert revision is not None
    assert (revision.kind, revision.label) == ("revision", "Revision main-tarball")


def test_blob_url_points_at_the_file_at_the_scanned_commit() -> None:
    revision = repo_revision(COMMIT)

    assert (
        blob_url("github.com/acme/app", revision, "src/config/prod.py", 12)
        == f"https://github.com/acme/app/blob/{COMMIT}/src/config/prod.py#L12"
    )
    assert (
        blob_url("gitlab.com/acme/app", revision, "src/main.py", 7)
        == f"https://gitlab.com/acme/app/-/blob/{COMMIT}/src/main.py#L7"
    )


@pytest.mark.parametrize(
    ("repo_value", "revision", "path"),
    [
        ("upload/my-app", repo_revision(SNAPSHOT), "app.py"),  # an upload has no forge
        ("github.com/acme/app", repo_revision(SNAPSHOT), "app.py"),  # a digest is not a commit
        ("github.com/acme/app", None, "app.py"),
        ("github.com/acme", repo_revision(COMMIT), "app.py"),  # no owner/name pair
        ("ghe.example.com/acme/app", repo_revision(COMMIT), "app.py"),  # unknown forge
    ],
)
def test_blob_url_is_none_without_a_forge_and_a_commit(
    repo_value: str, revision: Revision | None, path: str
) -> None:
    assert blob_url(repo_value, revision, path, 1) is None


def test_blob_url_percent_encodes_every_path_segment() -> None:
    url = blob_url("github.com/acme/app", repo_revision(COMMIT), "a b/c#d/%2e%2e.py", 3)

    assert url == f"https://github.com/acme/app/blob/{COMMIT}/a%20b/c%23d/%252e%252e.py#L3"


@pytest.mark.parametrize("path", ["../etc/passwd", "src/../../secret", "/etc/passwd", "", "a//b"])
def test_blob_url_refuses_a_path_that_escapes_the_repository(path: str) -> None:
    assert blob_url("github.com/acme/app", repo_revision(COMMIT), path, 1) is None


def test_blob_url_needs_a_positive_line() -> None:
    assert blob_url("github.com/acme/app", repo_revision(COMMIT), "app.py", 0) is None


def test_blob_url_supports_path_only_locations_without_line_fragment() -> None:
    revision = repo_revision(COMMIT)

    assert (
        blob_url("github.com/acme/app", revision, "backend/requirements.txt")
        == f"https://github.com/acme/app/blob/{COMMIT}/backend/requirements.txt"
    )
    assert (
        blob_url("gitlab.com/acme/app", revision, "poetry.lock", None)
        == f"https://gitlab.com/acme/app/-/blob/{COMMIT}/poetry.lock"
    )


def test_occurrences_reads_dependency_manifest_sources_as_path_only_locations() -> None:
    locations, total, truncated = _occurrences(
        {
            "ecosystem": "PyPI",
            "package": "requests",
            "version": "2.31.0",
            "sources": [
                {"path": "requirements.txt", "kind": "lockfile", "scope": "runtime"},
                {"path": "services/api/uv.lock", "kind": "lockfile", "scope": "dev"},
            ],
            "sources_truncated": True,
        }
    )

    assert locations == (
        ("requirements.txt", None, False, None),
        ("services/api/uv.lock", None, False, None),
    )
    assert total == 2
    assert truncated is True
