"""deploy and destroy, run against stand-in `confluent` and `terraform` commands (no cloud, no keys)."""

import json
import re
import stat
import sys

import pytest

from cyberhouse import config, deploy, destroy, infra

OUTPUT_NAMES = re.findall(r'^output "(\w+)"', (infra.CORE / "outputs.tf").read_text(encoding="utf-8"), flags=re.MULTILINE)
OUTPUTS = {name: f"{name}-value" for name in OUTPUT_NAMES} | {
    "region": "us-east-1",
    "organization_id": "org-1",
    "environment_id": "env-1",
    "cluster_id": "lkc-1",
}

FAKE_CONFLUENT = """#!/bin/sh
echo "confluent $*" >> "$CALLS"
case "$1 $2" in
  "environment list") exit 0 ;;
  "api-key describe") test -f "$CALLS.key" || exit 1 ;;
  "api-key create") touch "$CALLS.key"
                    echo "It may take a couple of minutes for the API key to be ready."
                    echo '{"api_key": "CLOUDKEY", "api_secret": "CLOUDSECRET"}' ;;
  "api-key delete") rm -f "$CALLS.key" ;;
  "iam rbac") case "$*" in
                *"--environment env-mine"*) echo '[{"principal": "User:u-me", "role": "EnvironmentAdmin"}]' ;;
                *) exit 1 ;;
              esac ;;
  *) exit 2 ;;
esac
"""

FAKE_TERRAFORM = """#!/bin/sh
echo "terraform $*" >> "$CALLS"
case "$1" in
  init) exit 0 ;;
  apply) grep -q 'confluent_cloud_api_key = "CLOUDKEY"' terraform.tfvars || exit 1
         echo '{"resources": [{"type": "confluent_environment"}]}' > terraform.tfstate ;;
  output) cat "$OUTPUTS_JSON" ;;
  destroy) echo '{"resources": []}' > terraform.tfstate ;;
  *) exit 2 ;;
esac
"""


def test_env_is_built_from_outputs_that_exist():
    env = infra.render_env(OUTPUTS)
    names = {line.split("=", 1)[0] for line in env.splitlines() if "=" in line}
    assert set(config.FLINK_KEYS) | set(config.KAFKA_KEYS) <= names
    assert "FLINK_REST_ENDPOINT=flink_rest_endpoint-value" in env
    assert (
        "LIGHTNING_MCP_ENDPOINT=https://mcp.us-east-1.aws.confluent.cloud/mcp/v1/context-engine"
        "/organizations/org-1/environments/env-1/kafka-clusters/lkc-1"
    ) in env


def test_api_key_is_read_past_the_cli_notice():
    assert infra.parse_api_key('Save this key.\n{"api_key": "K", "api_secret": "S"}') == ("K", "S")


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    if sys.platform == "win32":
        pytest.skip("the stand-in commands are shell scripts")
    bin_dir, core = tmp_path / "bin", tmp_path / "terraform" / "core"
    bin_dir.mkdir()
    core.mkdir(parents=True)
    for name, script in (("confluent", FAKE_CONFLUENT), ("terraform", FAKE_TERRAFORM)):
        path = bin_dir / name
        path.write_text(script, encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IEXEC)
    outputs_json = tmp_path / "outputs.json"
    outputs_json.write_text(json.dumps({k: {"value": v} for k, v in OUTPUTS.items()}), encoding="utf-8")
    monkeypatch.setenv("PATH", f"{bin_dir}:/usr/bin:/bin")
    monkeypatch.setenv("CALLS", str(tmp_path / "calls.log"))
    monkeypatch.setenv("OUTPUTS_JSON", str(outputs_json))
    monkeypatch.setattr(infra, "CORE", core)
    monkeypatch.setattr(infra, "STATE", core / "terraform.tfstate")
    monkeypatch.setattr(infra, "TFVARS", core / "terraform.tfvars")
    monkeypatch.setattr(infra, "CREDENTIALS", tmp_path / "credentials.env")
    monkeypatch.setattr(infra, "ENV_FILE", tmp_path / ".env")
    return tmp_path


def calls(sandbox) -> str:
    return (sandbox / "calls.log").read_text(encoding="utf-8")


def test_deploy_then_destroy(sandbox, monkeypatch):
    built = []
    monkeypatch.setattr(deploy, "create_tables", lambda: built.append(True) or True)
    monkeypatch.setattr(sys, "argv", ["deploy", "--yes"])
    deploy.main()

    assert built == [True]
    assert "KAFKA_API_KEY=kafka_api_key-value" in infra.ENV_FILE.read_text(encoding="utf-8")
    assert infra.saved_cloud_key() == ("CLOUDKEY", "CLOUDSECRET")
    assert infra.ENV_FILE.stat().st_mode & 0o077 == 0
    assert "terraform apply -auto-approve" in calls(sandbox)

    monkeypatch.setattr(sys, "argv", ["destroy", "--yes"])
    destroy.main()

    assert "terraform destroy -auto-approve" in calls(sandbox)
    assert "confluent api-key delete CLOUDKEY --force" in calls(sandbox)
    assert not any(path.exists() for path in (infra.ENV_FILE, infra.CREDENTIALS, infra.TFVARS))


def test_saying_no_creates_nothing(sandbox, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["deploy"])
    monkeypatch.setattr("builtins.input", lambda _prompt: "n")
    with pytest.raises(SystemExit):
        deploy.main()
    assert "api-key create" not in calls(sandbox) and "terraform" not in calls(sandbox)


def test_destroy_keeps_a_hand_written_env(sandbox, monkeypatch):
    monkeypatch.setattr(deploy, "create_tables", lambda: True)
    monkeypatch.setattr(sys, "argv", ["deploy", "--yes"])
    infra.ENV_FILE.write_text("KAFKA_API_KEY=mine\n", encoding="utf-8")
    deploy.main()
    assert (sandbox / ".env.backup").read_text(encoding="utf-8") == "KAFKA_API_KEY=mine\n"


def test_destroy_with_nothing_deployed_does_nothing(sandbox, monkeypatch, capsys):
    monkeypatch.setattr(sys, "argv", ["destroy", "--yes"])
    destroy.main()
    assert "Nothing is deployed" in capsys.readouterr().out
    assert not (sandbox / "calls.log").exists()


def test_deploy_into_an_existing_environment(sandbox, monkeypatch, capsys):
    monkeypatch.setattr(deploy, "create_tables", lambda: True)
    monkeypatch.setattr(sys, "argv", ["deploy", "--yes", "--environment", "env-mine"])
    deploy.main()
    assert infra.saved_tfvars() == {
        "cloud_region": "us-east-1",
        "confluent_cloud_api_key": "CLOUDKEY",
        "confluent_cloud_api_secret": "CLOUDSECRET",
        "existing_environment_id": "env-mine",
        "user_id": "u-me",
    }

    # A plain redeploy stays in that environment...
    monkeypatch.setattr(sys, "argv", ["deploy", "--yes"])
    deploy.main()
    assert infra.saved_tfvars()["existing_environment_id"] == "env-mine"

    # ...and moving it is refused until destroy.
    monkeypatch.setattr(sys, "argv", ["deploy", "--yes", "--environment", "env-other"])
    with pytest.raises(SystemExit, match="already deployed into env-mine"):
        deploy.main()

    monkeypatch.setattr(sys, "argv", ["destroy", "--yes"])
    destroy.main()
    assert "Your environment env-mine is kept" in capsys.readouterr().out


def test_an_environment_the_login_cannot_see_stops_before_any_key(sandbox, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["deploy", "--yes", "--environment", "env-nope"])
    with pytest.raises(SystemExit, match="Can't find env-nope"):
        deploy.main()
    assert "api-key create" not in calls(sandbox) and "terraform" not in calls(sandbox)


def test_a_malformed_environment_id_is_refused(sandbox, monkeypatch):
    monkeypatch.setattr(sys, "argv", ["deploy", "--yes", "--environment", "my-env"])
    with pytest.raises(SystemExit, match="not an environment ID"):
        deploy.main()
