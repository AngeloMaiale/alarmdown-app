#!/usr/bin/env bash
set -euo pipefail

REGION="${AWS_DEFAULT_REGION:-us-east-1}"

create_queue_with_dlq() {
  local queue_name="$1"
  local dlq_name="${queue_name}-dlq"

  awslocal sqs create-queue --queue-name "$dlq_name" --region "$REGION" >/dev/null
  local dlq_url
  dlq_url=$(awslocal sqs get-queue-url --queue-name "$dlq_name" --region "$REGION" --query 'QueueUrl' --output text)
  local dlq_arn
  dlq_arn=$(awslocal sqs get-queue-attributes --queue-url "$dlq_url" --attribute-names QueueArn --region "$REGION" --query 'Attributes.QueueArn' --output text)

  local redrive_policy
  redrive_policy="{\"deadLetterTargetArn\":\"${dlq_arn}\",\"maxReceiveCount\":\"3\"}"

  awslocal sqs create-queue \
    --queue-name "$queue_name" \
    --region "$REGION" \
    --attributes "{\"RedrivePolicy\":\"$(echo "$redrive_policy" | sed 's/"/\\"/g')\"}" >/dev/null
}

create_queue_with_dlq "check-jobs"
create_queue_with_dlq "check-results"
create_queue_with_dlq "alert-events"

awslocal ses verify-email-identity --email-address "alerts@alarmdown.local" --region "$REGION" >/dev/null

echo "LocalStack SQS queues (with DLQs) and SES dev identity initialized."
