"""``destroy`` — remove everything `uv run deploy` created.

  uv run destroy         # asks first
  uv run destroy --yes

Deletes the environment with its cluster, topics, tables, Flink pool, service accounts and API
keys, then the Cloud API key deploy created and the local .env. Stop `log-sim` first.

After `uv run deploy --environment env-xxxxx` it keeps your environment and deletes only the
cluster, Flink pool and keys deploy added. The table schemas stay in the environment's Schema
Registry: Flink registered them, not Terraform.
"""

from __future__ import annotations

import argparse
import sys

from cyberhouse import infra


def main() -> None:
    parser = argparse.ArgumentParser(description="Remove the Confluent Cyberhouse deployment from Confluent Cloud")
    parser.add_argument("--yes", action="store_true", help="Do not ask for confirmation")
    args = parser.parse_args()

    print("=== Confluent Cyberhouse: destroy ===")
    if not infra.has_resources():
        print("Nothing is deployed from this folder.")
        return
    if not infra.TFVARS.exists():
        sys.exit(f"{infra.TFVARS} is missing, so Terraform has no API key. Run `uv run deploy` once, then destroy.")
    kept = infra.saved_tfvars().get("existing_environment_id", "")
    question = (
        f"Delete the Confluent Cyberhouse cluster, Flink pool and keys in {kept}? The environment itself is kept."
        if kept
        else "Delete the Confluent Cyberhouse environment and everything in it?"
    )
    if not args.yes and not infra.confirm(question):
        sys.exit("Cancelled. Nothing was deleted.")

    if not (infra.terraform("init", "-input=false") and infra.terraform("destroy", "-auto-approve", "-input=false")):
        sys.exit("Terraform destroy failed (see above). Run `uv run destroy` again once the cause is fixed.")

    key, _ = infra.saved_cloud_key()
    if key:
        if infra.confluent("api-key", "delete", key, "--force").returncode == 0:
            print(f"Deleted the Cloud API key {key}.")
        else:
            print(f"Could not delete the Cloud API key {key}. Delete it with `confluent api-key delete {key}`.")
    infra.CREDENTIALS.unlink(missing_ok=True)
    infra.TFVARS.unlink(missing_ok=True)
    # Only the .env deploy wrote: one filled in by hand is yours.
    if infra.ENV_FILE.exists() and infra.ENV_FILE.read_text(encoding="utf-8").startswith(infra.ENV_HEADER):
        infra.ENV_FILE.unlink()
    print(f"Removed. Your environment {kept} is kept." if kept else "Everything is removed.")


if __name__ == "__main__":
    main()
