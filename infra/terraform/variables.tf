variable "aws_region" {
  description = "AWS region for all resources."
  type        = string
  default     = "us-east-1"
}

variable "environment" {
  description = "Deployment environment name, used in resource names and tags."
  type        = string
  default     = "dev"

  validation {
    condition     = can(regex("^[a-z0-9-]{2,16}$", var.environment))
    error_message = "environment must be 2 to 16 lowercase letters, digits or hyphens."
  }
}

variable "statement_retention_days" {
  description = "Days to keep noncurrent versions of statement objects."
  type        = number
  default     = 90
}
