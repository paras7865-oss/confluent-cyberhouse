"""``deploy`` — build everything in Confluent Cloud from your `confluent login` session.

  uv run deploy                             # new environment in us-east-1
  uv run deploy --environment env-xxxxx     # into an environment you already have
  uv run deploy --region us-west-2          # another AWS region
  uv run deploy --yes                       # skip the confirmation

No API keys to create or paste. Deploy:
  1. signs you in to the Confluent CLI if you aren't already,
  2. creates one Cloud API key from that session,
  3. runs Terraform (terraform/core): environment, cluster, Flink pool, service accounts, API keys
     (with --environment: a new cluster and Flink pool in your environment, and keys you own),
  4. writes .env from Terraform's outputs,
  5. creates the tables and seeds the entity profiles (the same as `uv run setup-tables`).

Running it again is safe: Terraform changes nothing that already exists, and a plain `uv run deploy`
reuses the environment and region of the last one. Takes about 10 minutes the first time.
`uv run destroy` removes what deploy created.
"""

from __future__ import annotations

import argparse
import sys

from cyberhouse import infra
from cyberhouse.setup_tables import create_tables

DEFAULT_REGION = "us-east-1"


def choose_target(flag_environment: str | None, flag_region: str | None) -> tuple[str, str]:
    """(existing environment ID or "", region) for this run, refusing to move a deployment that exists."""
    saved = infra.saved_tfvars() if infra.has_resources() else {}
    environment_id = (flag_environment or "").strip() or saved.get("existing_environment_id", "")
    region = flag_region or saved.get("cloud_region") or DEFAULT_REGION
    if environment_id and not infra.valid_environment_id(environment_id):
        sys.exit(f"'{environment_id}' is not an environment ID. Expected `env-` followed by letters and digits.")
    if saved and (environment_id, region) != (saved.get("existing_environment_id", ""), saved.get("cloud_region")):
        was = saved.get("existing_environment_id") or "a new environment"
        sys.exit(
            f"This folder is already deployed into {was} in {saved.get('cloud_region')}.\n"
            "  Run `uv run destroy` first to move it."
        )
    return environment_id, region


def main() -> None:
    parser = argparse.ArgumentParser(description="Deploy Confluent Cyberhouse to Confluent Cloud")
    parser.add_argument(
        "--environment",
        metavar="env-xxxxx",
        help="Deploy into this existing environment instead of creating one (you need EnvironmentAdmin on it)",
    )
    parser.add_argument("--region", help=f"AWS region (default {DEFAULT_REGION})")
    parser.add_argument("--yes", action="store_true", help="Do not ask for confirmation")
    args = parser.parse_args()

    print("=== Confluent Cyberhouse: deploy ===")
    infra.tool("terraform")  # fail before signing in, not after
    environment_id, region = choose_target(args.environment, args.region)
    infra.sign_in()

    user_id = ""
    if environment_id:
        user_id = infra.current_user_id(environment_id)
        if not user_id:
            sys.exit(
                f"Can't find {environment_id} with your login. Check the ID, and that you have EnvironmentAdmin "
                "on it, or run `confluent login` again."
            )

    if infra.has_resources():
        where = "your existing deployment"
    elif environment_id:
        where = f"your environment {environment_id} (a new cluster and Flink pool in {region})"
    else:
        where = f"a new Confluent Cloud environment in {region}"
    if not args.yes and not infra.confirm(f"Ready to deploy Confluent Cyberhouse into {where}?"):
        sys.exit("Cancelled. Nothing was created.")

    key, secret = infra.cloud_api_key()
    infra.write_private(infra.TFVARS, infra.render_tfvars(key, secret, region, environment_id, user_id))

    print("\nRunning Terraform (about 10 minutes the first time)...")
    if not (infra.terraform("init", "-input=false") and infra.terraform("apply", "-auto-approve", "-input=false")):
        sys.exit("Terraform failed (see above). Fix the cause and run `uv run deploy` again: it picks up where it stopped.")

    outputs = infra.terraform_outputs()
    infra.write_env(outputs)
    print("\nWrote .env with the new API keys.")

    print("\nCreating the tables and seeding the entity profiles...")
    if not create_tables():
        sys.exit("The environment is ready, but the tables are not. Run `uv run setup-tables` to try again.")

    print(f"""
Confluent Cyberhouse is deployed.
  In the Flink SQL workspace, use catalog {outputs["environment_name"]} and database {outputs["cluster_name"]}.
  Build the pipeline: uv run pipeline
  Start the logs:     uv run log-sim
  Remove everything:  uv run destroy""")


if __name__ == "__main__":
    main()
