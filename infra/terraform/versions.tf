terraform {
  required_version = ">= 1.14.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
  }
}

# Sample infrastructure for IaC scanning only. This configuration is validated, never applied
# from this repo. There is deliberately no backend block and no credentials anywhere.
provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "authguard"
      Service     = "ledger-api"
      Environment = var.environment
      ManagedBy   = "terraform"
    }
  }
}
