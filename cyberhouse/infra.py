"""Shared plumbing for `deploy` and `destroy`: the Confluent CLI, Terraform, and the files they write.

Nobody types an API key. `deploy` uses the signed-in Confluent CLI session to create one Cloud API
key, Terraform uses that key to build everything else, and the resulting keys land in `.env`.
All three files below are gitignored.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

from dotenv import dotenv_values

from cyberhouse import config

CORE = config.ROOT / "terraform" / "core"
STATE = CORE / "terraform.tfstate"
TFVARS = CORE / "terraform.tfvars"
CREDENTIALS = config.ROOT / "credentials.env"  # the Cloud API key deploy created, for reuse and for destroy
ENV_FILE = config.ROOT / ".env"  # what setup-tables and log-sim read
ENV_HEADER = "# Written by `uv run deploy`. Do not commit. `uv run destroy` removes it.\n"

ENVIRONMENT_ID = re.compile(r"env-[a-z0-9]+")

INSTALL_HINTS = {
    "confluent": "https://docs.confluent.io/confluent-cli/current/install.html",
    "terraform": "https://developer.hashicorp.com/terraform/install",
}


def tool(name: str) -> str:
    """Full path of an external tool, or exit saying where to get it."""
    path = shutil.which(name)
    if not path:
        sys.exit(f"`{name}` is not installed or not on your PATH. Install it: {INSTALL_HINTS[name]}")
    return path


def confluent(*args: str, timeout: int = 120) -> subprocess.CompletedProcess:
    """Run a Confluent CLI command quietly and return its result."""
    return subprocess.run(
        [tool("confluent"), *args], capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace"
    )


def signed_in() -> bool:
    return confluent("environment", "list").returncode == 0


def sign_in() -> None:
    """Make sure the Confluent CLI is signed in, running `confluent login` in this terminal if it isn't."""
    if signed_in():
        return
    print("You are not signed in to Confluent Cloud. Starting `confluent login`...")
    subprocess.run([tool("confluent"), "login"], check=False)
    if not signed_in():
        sys.exit("Still not signed in. Run `confluent login`, then `uv run deploy` again.")


def saved_cloud_key() -> tuple[str, str]:
    saved = dotenv_values(CREDENTIALS) if CREDENTIALS.exists() else {}
    return (saved.get("CONFLUENT_CLOUD_API_KEY") or "").strip(), (saved.get("CONFLUENT_CLOUD_API_SECRET") or "").strip()


def save_cloud_key(key: str, secret: str) -> None:
    write_private(CREDENTIALS, f"CONFLUENT_CLOUD_API_KEY={key}\nCONFLUENT_CLOUD_API_SECRET={secret}\n")


def parse_api_key(stdout: str) -> tuple[str, str]:
    """The key and secret from `confluent api-key create -o json` (the CLI can print a notice first)."""
    created = json.loads(stdout[stdout.index("{") :])
    return created["api_key"], created["api_secret"]


def cloud_api_key() -> tuple[str, str]:
    """The Cloud API key from an earlier deploy if the signed-in account still has it, else a new one."""
    key, secret = saved_cloud_key()
    if key and secret and confluent("api-key", "describe", key, "-o", "json").returncode == 0:
        print("Using the Cloud API key from your last deploy.")
        return key, secret
    if key and STATE.exists() and has_resources():
        sys.exit(
            f"This folder has a deployment, but its Cloud API key {key} is not visible to the signed-in account.\n"
            "  Sign in to the account that deployed it (`confluent login`) and run this again."
        )
    result = confluent("api-key", "create", "--resource", "cloud", "--description", "cyberhouse deploy key", "-o", "json")
    if result.returncode != 0:
        hint = ""
        if "api keys per user" in result.stderr.lower():
            hint = "\n  You have the most Cloud API keys allowed. Delete one: `confluent api-key list --current-user`."
        sys.exit(f"Could not create a Cloud API key: {result.stderr.strip()}{hint}")
    try:
        key, secret = parse_api_key(result.stdout)
    except (ValueError, KeyError):
        sys.exit("Could not read the new Cloud API key from the Confluent CLI output.")
    save_cloud_key(key, secret)
    print("Created a Cloud API key for Terraform.")
    return key, secret


def write_private(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)


def render_tfvars(key: str, secret: str, region: str, environment_id: str = "", user_id: str = "") -> str:
    """terraform.tfvars for terraform/core. environment_id and user_id are set only for an existing environment."""
    text = f'cloud_region = "{region}"\nconfluent_cloud_api_key = "{key}"\nconfluent_cloud_api_secret = "{secret}"\n'
    if environment_id:
        text += f'existing_environment_id = "{environment_id}"\nuser_id = "{user_id}"\n'
    return text


def saved_tfvars() -> dict[str, str]:
    """What the last deploy wrote to terraform.tfvars ({} before the first one)."""
    if not TFVARS.exists():
        return {}
    return dict(re.findall(r'^(\w+)\s*=\s*"(.*)"\s*$', TFVARS.read_text(encoding="utf-8"), flags=re.MULTILINE))


def valid_environment_id(value: str) -> bool:
    return bool(ENVIRONMENT_ID.fullmatch(value))


def current_user_id(environment_id: str) -> str:
    """The signed-in user's `u-...` ID, or "" when the login cannot see that environment.

    Read from the user's own role bindings, scoped to the environment: that works for someone who is
    only EnvironmentAdmin there.
    """
    result = confluent("iam", "rbac", "role-binding", "list", "--current-user", "--environment", environment_id, "-o", "json")
    if result.returncode != 0:
        return ""
    try:
        rows = json.loads(result.stdout[result.stdout.index("[") :])  # the CLI can print a notice first
    except ValueError:
        return ""
    for row in rows:
        principal = row.get("principal") if isinstance(row, dict) else None
        if isinstance(principal, str) and principal.startswith("User:"):
            return principal.removeprefix("User:")
    return ""


def terraform(*args: str) -> bool:
    """Run Terraform in terraform/core, streaming its output. True if it succeeded."""
    return subprocess.run([tool("terraform"), *args], cwd=CORE, check=False).returncode == 0


def terraform_outputs() -> dict[str, str]:
    result = subprocess.run(
        [tool("terraform"), "output", "-json"], cwd=CORE, capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if result.returncode != 0:
        sys.exit(f"Could not read the Terraform outputs: {result.stderr.strip()}")
    return {name: output["value"] for name, output in json.loads(result.stdout).items()}


def has_resources() -> bool:
    """Whether Terraform state holds anything, i.e. a deployment exists."""
    try:
        return bool(json.loads(STATE.read_text(encoding="utf-8")).get("resources"))
    except (OSError, ValueError):
        return False


def lightning_mcp_endpoint(outputs: dict[str, str]) -> str:
    return (
        f"https://mcp.{outputs['region']}.aws.confluent.cloud/mcp/v1/context-engine"
        f"/organizations/{outputs['organization_id']}/environments/{outputs['environment_id']}"
        f"/kafka-clusters/{outputs['cluster_id']}"
    )


def render_env(outputs: dict[str, str]) -> str:
    """The .env every command reads, from terraform/core's outputs."""
    values = {
        "CONFLUENT_ORGANIZATION_ID": outputs["organization_id"],
        "CONFLUENT_ENVIRONMENT_ID": outputs["environment_id"],
        "CONFLUENT_ENVIRONMENT_NAME": outputs["environment_name"],
        "CONFLUENT_CLUSTER_ID": outputs["cluster_id"],
        "CONFLUENT_CLUSTER_NAME": outputs["cluster_name"],
        "CONFLUENT_REGION": outputs["region"],
        "FLINK_COMPUTE_POOL_ID": outputs["flink_compute_pool_id"],
        "FLINK_REST_ENDPOINT": outputs["flink_rest_endpoint"],
        "FLINK_API_KEY": outputs["flink_api_key"],
        "FLINK_API_SECRET": outputs["flink_api_secret"],
        "KAFKA_BOOTSTRAP": outputs["kafka_bootstrap"],
        "KAFKA_API_KEY": outputs["kafka_api_key"],
        "KAFKA_API_SECRET": outputs["kafka_api_secret"],
        "SCHEMA_REGISTRY_URL": outputs["schema_registry_url"],
        "SCHEMA_REGISTRY_API_KEY": outputs["schema_registry_api_key"],
        "SCHEMA_REGISTRY_API_SECRET": outputs["schema_registry_api_secret"],
        "LIGHTNING_API_KEY": outputs["lightning_api_key"],
        "LIGHTNING_API_SECRET": outputs["lightning_api_secret"],
        "LIGHTNING_MCP_ENDPOINT": lightning_mcp_endpoint(outputs),
    }
    return ENV_HEADER + "".join(f"{name}={value}\n" for name, value in values.items())


def write_env(outputs: dict[str, str]) -> None:
    """Write .env, keeping a hand-written one as .env.backup."""
    if ENV_FILE.exists() and not ENV_FILE.read_text(encoding="utf-8").startswith(ENV_HEADER):
        shutil.copy2(ENV_FILE, ENV_FILE.with_name(".env.backup"))
        print("Kept your existing .env as .env.backup.")
    write_private(ENV_FILE, render_env(outputs))


def confirm(question: str) -> bool:
    return input(f"{question} (y/n) ").strip().lower() in ("y", "yes")
