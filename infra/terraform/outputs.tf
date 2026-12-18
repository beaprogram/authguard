output "statements_bucket" {
  description = "Name of the statements bucket."
  value       = aws_s3_bucket.statements.bucket
}

output "ledger_api_role_arn" {
  description = "ARN of the ledger-api runtime role."
  value       = aws_iam_role.ledger_api.arn
}
