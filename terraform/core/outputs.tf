# `uv run deploy` turns these into .env, which every command reads.

output "organization_id" {
  value = data.confluent_organization.main.id
}

output "environment_id" {
  value = local.env_id
}

output "environment_name" {
  value       = local.env_display_name
  description = "The Flink catalog"
}

output "cluster_id" {
  value = confluent_kafka_cluster.standard.id
}

output "cluster_name" {
  value       = confluent_kafka_cluster.standard.display_name
  description = "The Flink database"
}

output "region" {
  value = var.cloud_region
}

output "kafka_bootstrap" {
  value = confluent_kafka_cluster.standard.bootstrap_endpoint
}

output "kafka_api_key" {
  value     = confluent_api_key.app-manager-kafka-api-key.id
  sensitive = true
}

output "kafka_api_secret" {
  value     = confluent_api_key.app-manager-kafka-api-key.secret
  sensitive = true
}

output "schema_registry_url" {
  value = data.confluent_schema_registry_cluster.sr-cluster.rest_endpoint
}

output "schema_registry_api_key" {
  value     = confluent_api_key.app-manager-schema-registry-api-key.id
  sensitive = true
}

output "schema_registry_api_secret" {
  value     = confluent_api_key.app-manager-schema-registry-api-key.secret
  sensitive = true
}

output "flink_compute_pool_id" {
  value = confluent_flink_compute_pool.main.id
}

output "flink_rest_endpoint" {
  value = data.confluent_flink_region.main.rest_endpoint
}

output "flink_api_key" {
  value     = confluent_api_key.app-manager-flink-api-key.id
  sensitive = true
}

output "flink_api_secret" {
  value     = confluent_api_key.app-manager-flink-api-key.secret
  sensitive = true
}

output "lightning_api_key" {
  value     = confluent_api_key.lightning-global.id
  sensitive = true
}

output "lightning_api_secret" {
  value     = confluent_api_key.lightning-global.secret
  sensitive = true
}

output "existing_environment" {
  value       = local.existing
  description = "True when core deployed into an existing environment instead of creating one"
}
