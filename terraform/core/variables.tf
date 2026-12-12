# `uv run deploy` writes terraform.tfvars with these; nobody types them.

variable "resource_prefix" {
  description = "Prefix for every named Confluent resource. A random suffix is appended so deployments can coexist in one organization."
  type        = string
  default     = "cyberhouse"

  validation {
    condition     = can(regex("^[a-z0-9-]{1,32}$", var.resource_prefix))
    error_message = "resource_prefix must be lowercase alphanumeric/hyphen, 1-32 chars."
  }
}

variable "cloud_region" {
  description = "AWS region. Lightning Tables and Confluent-hosted models are AWS-only; it must be a region that supports them."
  type        = string
  default     = "us-east-1"
}

variable "confluent_cloud_api_key" {
  description = "Confluent Cloud API key, created by `uv run deploy` from the signed-in CLI session"
  type        = string
  sensitive   = true
}

variable "confluent_cloud_api_secret" {
  description = "Confluent Cloud API secret"
  type        = string
  sensitive   = true
}

# Deploy into an environment you already have. You may be only EnvironmentAdmin there, so core
# creates no environment, service accounts, role bindings or ACLs, and user_id owns every API key.
variable "existing_environment_id" {
  description = "ID of an existing Confluent environment (env-...) to deploy into. Empty (the default) creates a new environment."
  type        = string
  default     = ""
}

variable "user_id" {
  description = "ID of the deploying Confluent user (u-...). Owns every API key when existing_environment_id is set."
  type        = string
  default     = ""
}
