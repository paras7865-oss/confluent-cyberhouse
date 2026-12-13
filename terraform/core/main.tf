# ===========================================================================
# Core infrastructure for Confluent Cyberhouse (AWS-only).
#
# Adapted from terraform/core in confluentinc/quickstart-streamhouse (Apache-2.0),
# trimmed to what this project needs: one new environment, a Standard cluster, a
# Flink compute pool, the app-manager service account with its Kafka, Schema
# Registry and Flink API keys, and a read-only service account with the Global
# API key that Lightning Tables queries and their MCP endpoint need.
#
# existing_environment_id deploys into an environment you already have, where you
# may be only EnvironmentAdmin: core then creates no environment, service accounts,
# role bindings or ACLs, and you (user_id) own every API key instead.
#
# The tables are not here: `uv run setup-tables` creates them from sql/.
# ===========================================================================

resource "random_id" "resource_suffix" {
  byte_length = 4
}

locals {
  cloud_provider = "AWS"
  region         = var.cloud_region
  name           = "${var.resource_prefix}-${random_id.resource_suffix.hex}"

  # Existing environment: look it up instead of creating one; the user owns the keys.
  # one(...[*]) reads a counted resource without indexing it when its count is 0.
  existing         = var.existing_environment_id != ""
  env_id           = local.existing ? one(data.confluent_environment.existing[*].id) : one(confluent_environment.main[*].id)
  env_display_name = local.existing ? one(data.confluent_environment.existing[*].display_name) : one(confluent_environment.main[*].display_name)

  user_owner = {
    id          = var.user_id
    api_version = "iam/v2"
    kind        = "User"
  }
  # Owner of the Kafka, Schema Registry and Flink keys.
  key_owner = local.existing ? local.user_owner : {
    id          = one(confluent_service_account.app-manager[*].id)
    api_version = one(confluent_service_account.app-manager[*].api_version)
    kind        = one(confluent_service_account.app-manager[*].kind)
  }
  # Owner of the Global key.
  lightning_key_owner = local.existing ? local.user_owner : {
    id          = one(confluent_service_account.lightning-reader[*].id)
    api_version = one(confluent_service_account.lightning-reader[*].api_version)
    kind        = one(confluent_service_account.lightning-reader[*].kind)
  }
}

data "confluent_organization" "main" {}

data "confluent_environment" "existing" {
  count = local.existing ? 1 : 0
  id    = var.existing_environment_id

  lifecycle {
    precondition {
      condition     = var.user_id != ""
      error_message = "user_id must be set when existing_environment_id is: the deploying user owns every API key in an existing environment."
    }
  }
}

resource "confluent_environment" "main" {
  count = local.existing ? 0 : 1

  display_name = "${local.name}-env"

  stream_governance {
    package = "ADVANCED"
  }
}

resource "confluent_kafka_cluster" "standard" {
  display_name = "${local.name}-cluster"
  availability = "SINGLE_ZONE"
  cloud        = local.cloud_provider
  region       = local.region
  standard {}

  environment {
    id = local.env_id
  }
}

data "confluent_schema_registry_cluster" "sr-cluster" {
  environment {
    id = local.env_id
  }

  depends_on = [
    confluent_kafka_cluster.standard
  ]
}

resource "confluent_flink_compute_pool" "main" {
  display_name = "${local.name}-compute-pool"
  cloud        = local.cloud_provider
  region       = local.region
  max_cfu      = 20

  environment {
    id = local.env_id
  }
}

data "confluent_flink_region" "main" {
  cloud  = local.cloud_provider
  region = local.region
}

# ---------------------------------------------------------------------------
# app-manager: owns the Kafka, Schema Registry and Flink keys the scripts use.
# ---------------------------------------------------------------------------

resource "confluent_service_account" "app-manager" {
  count = local.existing ? 0 : 1

  display_name = "${local.name}-app-manager"
  description  = "Service account to manage the ${local.name} Kafka cluster and Flink statements"

  # Created only once the environment exists: a login that cannot create one then fails before
  # making service accounts it may not be allowed to delete.
  depends_on = [confluent_environment.main]
}

resource "confluent_role_binding" "app-manager-environment-admin" {
  count = local.existing ? 0 : 1

  principal   = "User:${confluent_service_account.app-manager[0].id}"
  role_name   = "EnvironmentAdmin"
  crn_pattern = confluent_environment.main[0].resource_name
}

resource "confluent_api_key" "app-manager-kafka-api-key" {
  display_name = "${local.name}-app-manager-kafka-api-key"
  description  = "Kafka API key owned by the deploying user or the app-manager service account"
  owner {
    id          = local.key_owner.id
    api_version = local.key_owner.api_version
    kind        = local.key_owner.kind
  }

  managed_resource {
    id          = confluent_kafka_cluster.standard.id
    api_version = confluent_kafka_cluster.standard.api_version
    kind        = confluent_kafka_cluster.standard.kind

    environment {
      id = local.env_id
    }
  }

  depends_on = [
    confluent_role_binding.app-manager-environment-admin
  ]
}

resource "confluent_api_key" "app-manager-schema-registry-api-key" {
  display_name = "${local.name}-app-manager-sr-api-key"
  description  = "Schema Registry API key owned by the deploying user or the app-manager service account"
  owner {
    id          = local.key_owner.id
    api_version = local.key_owner.api_version
    kind        = local.key_owner.kind
  }

  managed_resource {
    id          = data.confluent_schema_registry_cluster.sr-cluster.id
    api_version = data.confluent_schema_registry_cluster.sr-cluster.api_version
    kind        = data.confluent_schema_registry_cluster.sr-cluster.kind

    environment {
      id = local.env_id
    }
  }

  depends_on = [
    confluent_role_binding.app-manager-environment-admin
  ]
}

resource "confluent_api_key" "app-manager-flink-api-key" {
  display_name = "${local.name}-app-manager-flink-api-key"
  description  = "Flink API key owned by the deploying user or the app-manager service account"
  owner {
    id          = local.key_owner.id
    api_version = local.key_owner.api_version
    kind        = local.key_owner.kind
  }

  managed_resource {
    id          = data.confluent_flink_region.main.id
    api_version = data.confluent_flink_region.main.api_version
    kind        = data.confluent_flink_region.main.kind

    environment {
      id = local.env_id
    }
  }

  depends_on = [
    confluent_role_binding.app-manager-environment-admin
  ]
}

# ---------------------------------------------------------------------------
# app-manager ACLs: read/write/create topics and read groups, so the simulator
# and Flink can create and fill the topics.
# ---------------------------------------------------------------------------

locals {
  app_manager_acls = {
    read-on-topic       = { resource_type = "TOPIC", resource_name = "*", operation = "READ" }
    write-on-topic      = { resource_type = "TOPIC", resource_name = "*", operation = "WRITE" }
    create-topic        = { resource_type = "TOPIC", resource_name = "*", operation = "CREATE" }
    read-on-group       = { resource_type = "GROUP", resource_name = "*", operation = "READ" }
    describe-on-cluster = { resource_type = "CLUSTER", resource_name = "kafka-cluster", operation = "DESCRIBE" }
  }
}

resource "confluent_kafka_acl" "app-manager" {
  # In an existing environment your EnvironmentAdmin role covers this, so there are no ACLs.
  for_each = local.existing ? {} : local.app_manager_acls

  kafka_cluster {
    id = confluent_kafka_cluster.standard.id
  }
  resource_type = each.value.resource_type
  resource_name = each.value.resource_name
  pattern_type  = "LITERAL"
  principal     = "User:${confluent_service_account.app-manager[0].id}"
  host          = "*"
  operation     = each.value.operation
  permission    = "ALLOW"
  rest_endpoint = confluent_kafka_cluster.standard.rest_endpoint
  credentials {
    key    = confluent_api_key.app-manager-kafka-api-key.id
    secret = confluent_api_key.app-manager-kafka-api-key.secret
  }
}

# ---------------------------------------------------------------------------
# lightning-reader: read-only service account and the Global API key that
# Lightning Tables queries and their MCP endpoint authenticate with.
# ---------------------------------------------------------------------------

resource "confluent_service_account" "lightning-reader" {
  count = local.existing ? 0 : 1

  display_name = "${local.name}-lightning-reader"
  description  = "Read-only service account for Lightning Tables queries and their MCP endpoint"

  # Created only once the environment exists: a login that cannot create one then fails before
  # making service accounts it may not be allowed to delete.
  depends_on = [confluent_environment.main]
}

resource "confluent_role_binding" "lightning-reader-topics" {
  count = local.existing ? 0 : 1

  principal = "User:${confluent_service_account.lightning-reader[0].id}"
  role_name = "DeveloperRead"
  # DeveloperRead must target a resource type (topic=*), not the cluster root CRN.
  crn_pattern = "${confluent_kafka_cluster.standard.rbac_crn}/kafka=${confluent_kafka_cluster.standard.id}/topic=*"
}

resource "confluent_role_binding" "lightning-reader-subjects" {
  count = local.existing ? 0 : 1

  principal = "User:${confluent_service_account.lightning-reader[0].id}"
  role_name = "DeveloperRead"
  # DeveloperRead on subject=* is the Schema Registry read equivalent.
  crn_pattern = "${data.confluent_schema_registry_cluster.sr-cluster.resource_name}/subject=*"
}

resource "confluent_api_key" "lightning-global" {
  display_name = "${local.name}-lightning-global-api-key"
  description  = "Global API key for Lightning Tables queries, owned by the deploying user or the lightning-reader service account"
  owner {
    id          = local.lightning_key_owner.id
    api_version = local.lightning_key_owner.api_version
    kind        = local.lightning_key_owner.kind
  }

  managed_resource {
    id          = "global"
    api_version = "global/v1"
    kind        = "Global"
  }

  depends_on = [
    confluent_role_binding.lightning-reader-topics,
    confluent_role_binding.lightning-reader-subjects,
  ]
}
