"""Unit tests for pure-stdlib GitHub Actions checks (`sandbox_tools/ci_checks.py`, #95)."""

from pathlib import Path

import pytest

from attacksurf.sandbox_tools.ci_checks import (
    extract_workflow_deploy_targets,
    is_workflow_path,
    repository_wrapper_prefix,
    scan_workflow,
)

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "code_config"


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (".github/workflows/ci.yml", True),
        (".github/workflows/release.yaml", True),
        (".github/workflows/CI.YML", True),
        (".github/workflows/.hidden.yml", False),
        (".github/workflows/sub/ci.yml", False),
        (".github/dependabot.yml", False),
        ("workflows/ci.yml", False),
        ("k8s/deployment.yaml", False),
    ],
)
def test_is_workflow_path_matches_only_top_level_github_workflows(
    path: str, expected: bool
) -> None:
    assert is_workflow_path(path) is expected


def test_repository_wrapper_prefix_strips_only_a_single_common_directory() -> None:
    assert (
        repository_wrapper_prefix(["demo-main/.github/workflows/ci.yml", "demo-main/app.py"])
        == "demo-main/"
    )
    assert repository_wrapper_prefix(["demo-main/app.py", "README.md"]) == ""
    assert repository_wrapper_prefix(["a/x", "b/y"]) == ""
    assert repository_wrapper_prefix([".github/workflows/ci.yml"]) == ""
    assert repository_wrapper_prefix([]) == ""


def test_block_scalar_step_stops_before_sibling_env_mapping() -> None:
    workflow = """
name: Safe interpolation
on: pull_request
permissions:
  contents: read
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: |
          echo "PR title: $TITLE"
        env:
          TITLE: ${{ github.event.pull_request.title }}
"""
    assert scan_workflow(".github/workflows/safe-env.yml", workflow) == []


@pytest.mark.parametrize(
    ("fixture_dir", "filename", "expected_rule"),
    [
        ("ci_pull_request_target_checkout", "pr.yml", "code.ci.pull_request_target_checkout"),
        ("ci_script_injection", "greet.yml", "code.ci.script_injection"),
        ("ci_unpinned_action", "lint.yml", "code.ci.unpinned_action"),
        ("ci_excessive_permissions", "release.yml", "code.ci.excessive_permissions"),
    ],
)
def test_rule_fixtures_trigger_only_their_expected_ci_rule(
    fixture_dir: str, filename: str, expected_rule: str
) -> None:
    rel_path = f".github/workflows/{filename}"
    text = (FIXTURES / fixture_dir / rel_path).read_text(encoding="utf-8")

    findings = scan_workflow(rel_path, text)

    assert [f["rule"] for f in findings] == [expected_rule]
    assert findings[0]["family"] == "ci"
    assert findings[0]["path"] == rel_path
    assert findings[0]["line"] >= 1


def test_clean_workflow_fixture_stays_silent() -> None:
    rel_path = ".github/workflows/ci.yml"
    text = (FIXTURES / "clean" / rel_path).read_text(encoding="utf-8")

    assert scan_workflow(rel_path, text) == []


def test_missing_permissions_is_flagged_when_not_defined_on_every_job() -> None:
    workflow = """
name: Missing perms
on: [push, pull_request]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: echo ok
"""
    findings = scan_workflow(".github/workflows/build.yml", workflow)

    assert len(findings) == 1
    assert findings[0]["rule"] == "code.ci.excessive_permissions"
    assert findings[0]["meta"] == {"reason": "missing_permissions"}


def test_per_job_restricted_permissions_satisfy_missing_top_level_check() -> None:
    workflow = """
name: Job perms
on: push
jobs:
  build:
    permissions:
      contents: read
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
  deploy:
    permissions: { contents: read }
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
"""
    assert scan_workflow(".github/workflows/build.yml", workflow) == []


def test_job_level_write_all_and_reusable_unpinned_workflow_are_flagged() -> None:
    workflow = """
name: Reusable
on: push
permissions:
  contents: read
jobs:
  call-third-party:
    permissions: write-all
    uses: other-org/shared/.github/workflows/build.yml@main
"""
    findings = scan_workflow(".github/workflows/reusable.yml", workflow)
    rules = sorted(f["rule"] for f in findings)

    assert rules == ["code.ci.excessive_permissions", "code.ci.unpinned_action"]


def test_multiline_run_block_tracks_exact_line_of_script_injection() -> None:
    workflow = """name: Multiline
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Inspect comment
        run: |
          echo "starting"
          echo "${{ github.event.comment.body }}"
          echo "done"
"""
    findings = scan_workflow(".github/workflows/multiline.yml", workflow)

    assert len(findings) == 1
    assert findings[0]["rule"] == "code.ci.script_injection"
    assert findings[0]["line"] == 12
    assert findings[0]["meta"]["expression"] == "${{ github.event.comment.body }}"


def test_plain_multiline_run_script_reports_injection_at_its_source_line() -> None:
    workflow = """name: Plain multiline
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Inspect title
        run: echo start &&
          echo "${{ github.event.pull_request.title }}"
"""
    findings = scan_workflow(".github/workflows/plain-multiline.yml", workflow)

    assert len(findings) == 1
    assert findings[0]["rule"] == "code.ci.script_injection"
    assert findings[0]["line"] == 11
    assert findings[0]["meta"]["expression"] == "${{ github.event.pull_request.title }}"


def test_plain_multiline_run_script_stops_before_sibling_env_mapping() -> None:
    workflow = """
name: Safe plain multiline
on: pull_request
permissions:
  contents: read
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - run: echo start &&
          echo "$TITLE"
        env:
          TITLE: ${{ github.event.pull_request.title }}
"""
    assert scan_workflow(".github/workflows/plain-safe.yml", workflow) == []


def test_quoted_multiline_run_script_reports_injection_at_its_source_line() -> None:
    workflow = """name: Quoted multiline
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - name: Inspect title
        run: 'echo start &&
          echo "${{ github.event.pull_request.title }}"'
"""
    findings = scan_workflow(".github/workflows/quoted-multiline.yml", workflow)

    assert len(findings) == 1
    assert findings[0]["rule"] == "code.ci.script_injection"
    assert findings[0]["meta"]["expression"] == "${{ github.event.pull_request.title }}"


def test_pull_request_target_without_pr_head_checkout_is_clean() -> None:
    workflow = """
name: Safe PRT
on: pull_request_target
permissions:
  contents: read
jobs:
  label:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: echo "base branch only"
"""
    assert scan_workflow(".github/workflows/safe-prt.yml", workflow) == []


def test_multiline_flow_sequence_steps_are_still_scanned() -> None:
    workflow = """
name: Flow steps
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps: [
      {run: 'echo "${{ github.event.pull_request.title }}"'},
      {uses: thirdparty/some-action@v1}
    ]
"""
    findings = scan_workflow(".github/workflows/flow-steps.yml", workflow)

    rules = [f["rule"] for f in findings]
    assert "code.ci.script_injection" in rules
    assert "code.ci.unpinned_action" in rules


def test_json_style_flow_mapping_steps_with_adjacent_colons_are_scanned() -> None:
    workflow = (
        "\nname: JSON-style flow steps\non: pull_request\npermissions:\n  contents: read\n"
        "jobs:\n  check:\n    runs-on: ubuntu-latest\n    steps: ["
        '{"uses":"someone/action@v1"},'
        "{'uses':'other/action@v2'},"
        '{"run":"echo \\"${{ github.event.pull_request.title }}\\""}]\n'
    )
    findings = scan_workflow(".github/workflows/json-flow.yml", workflow)

    actions = [f["meta"]["action"] for f in findings if f["rule"] == "code.ci.unpinned_action"]
    assert actions == ["someone/action@v1", "other/action@v2"]
    assert any(f["rule"] == "code.ci.script_injection" for f in findings)


def test_json_style_top_level_workflow_and_nested_flow_mappings_are_scanned() -> None:
    workflow = """{
  "name":"JSON workflow",
  "on":{"pull_request_target":{}},
  "permissions":{"contents":"read"},
  "jobs":{
    "check":{
      "runs-on":"ubuntu-latest",
      "steps":[
        {"uses":"actions/checkout@v4","with":{"ref":"${{ github.event.pull_request.head.sha }}"}},
        {"uses":"someone/action@v1"},
        {"run":"echo ${{ github.event.pull_request.title }}"}
      ]
    }
  }
}
"""
    findings = scan_workflow(".github/workflows/json-root.yml", workflow)

    rules = {f["rule"] for f in findings}
    assert rules == {
        "code.ci.pull_request_target_checkout",
        "code.ci.unpinned_action",
        "code.ci.script_injection",
    }


def test_multiline_flow_sequence_with_comments_and_escaped_backslashes_is_scanned() -> None:
    workflow = r"""
name: Flow edge cases
on: pull_request
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps: [
      # keep scanning past comments inside flow collections
      {"name":"ends with slash\\","uses":"someone/action@v1"}
    ]
"""
    findings = scan_workflow(".github/workflows/flow-edge.yml", workflow)

    assert [f["rule"] for f in findings] == ["code.ci.unpinned_action"]


def test_first_party_local_and_digest_docker_actions_are_not_flagged_unpinned() -> None:
    workflow = """
name: Actions variants
on: push
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: ./local-action
      - uses: actions/checkout@v4
      - uses: github/codeql-action/init@v3
      - uses: docker://alpine@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
      - uses: docker://alpine:3.20
"""
    findings = scan_workflow(".github/workflows/actions.yml", workflow)

    assert len(findings) == 1
    assert findings[0]["rule"] == "code.ci.unpinned_action"
    assert findings[0]["meta"]["action"] == "docker://alpine:3.20"


def test_extract_workflow_deploy_targets_collects_environments_and_deploy_actions() -> None:
    workflow = """
name: Deploy
on: push
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
  deploy-prod:
    runs-on: ubuntu-latest
    environment:
      name: production
    steps:
      - uses: actions/checkout@v4
      - uses: aws-actions/configure-aws-credentials@e3dd6a429d646e554a91220a771c7b9872a21627
      - uses: aws-actions/amazon-ecs-deploy-task-definition@v1
"""
    targets = extract_workflow_deploy_targets(".github/workflows/deploy.yml", workflow)
    assert targets == [
        {
            "path": ".github/workflows/deploy.yml",
            "job": "deploy-prod",
            "environment": "production",
            "actions": [
                "aws-actions/configure-aws-credentials",
                "aws-actions/amazon-ecs-deploy-task-definition",
            ],
        }
    ]
