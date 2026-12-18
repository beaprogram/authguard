# Runtime role for ledger-api (as an ECS task). Least privilege: read and write statement
# objects under one prefix, use the bucket's KMS key only through S3, nothing else.

resource "aws_iam_role" "ledger_api" {
  name                 = "${local.name_prefix}-ledger-api"
  description          = "Runtime role for the ledger-api ECS task"
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "EcsTasksOnlyFromThisAccount"
        Effect    = "Allow"
        Principal = { Service = "ecs-tasks.amazonaws.com" }
        Action    = "sts:AssumeRole"
        # Confused-deputy protection: only tasks in this account may assume the role.
        Condition = {
          StringEquals = { "aws:SourceAccount" = local.account_id }
          ArnLike      = { "aws:SourceArn" = "arn:aws:ecs:${var.aws_region}:${local.account_id}:*" }
        }
      }
    ]
  })
}

resource "aws_iam_role_policy" "ledger_api_statements" {
  name = "statements-access"
  role = aws_iam_role.ledger_api.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadWriteStatementObjects"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = "${aws_s3_bucket.statements.arn}/statements/*"
      },
      {
        Sid      = "ListStatementPrefixOnly"
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = aws_s3_bucket.statements.arn
        Condition = {
          StringLike = { "s3:prefix" = ["statements/*"] }
        }
      },
      {
        Sid      = "UseKeyOnlyViaS3"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = aws_kms_key.statements.arn
        Condition = {
          StringEquals = { "kms:ViaService" = "s3.${var.aws_region}.amazonaws.com" }
        }
      }
    ]
  })
}
