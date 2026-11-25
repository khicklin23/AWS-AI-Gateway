# Secure AI Gateway: see PROJECT_SPEC.md section 9.
STAGE   ?= dev
PROFILE ?= aigw
REGION  ?= us-east-2
STACK   := aigw-$(STAGE)
VENV    := .venv/bin
AWS     := aws --profile $(PROFILE) --region $(REGION)

.PHONY: help hooks test lint validate build deploy-dev eval logs teardown-dev \
	splunk-up splunk-down splunk-setup forward teardown-prod upload-docs ui

help:
	@grep -E '^[a-z-]+:' Makefile | cut -d: -f1

hooks:
	git config core.hooksPath .githooks

# pytest exits 5 when no tests are collected; treat that as success.
test:
	$(VENV)/pytest -q || [ $$? -eq 5 ]

lint:
	$(VENV)/ruff check src tests scripts
	$(VENV)/bandit -q -r src
	python3 scripts/secret_scan.py --all

validate:
	sam validate --lint --region $(REGION)
	$(VENV)/cfn-lint template.yaml

build:
	sam build --config-env $(STAGE)

deploy-dev:
	@echo "This creates BILLABLE resources in stack aigw-dev (interface endpoints bill hourly)."
	@read -p "Type 'deploy' to continue: " ans && [ "$$ans" = "deploy" ]
	sam deploy --config-env dev --profile $(PROFILE)

# Sample docs + synthetic sensitive docs share the docs/ prefix the Lambda reads.
upload-docs:
	@BUCKET=$$($(AWS) cloudformation describe-stacks --stack-name $(STACK) \
	  --query "Stacks[0].Outputs[?OutputKey=='DocsBucketName'].OutputValue" --output text); \
	$(AWS) s3 sync docs/sample-company/ s3://$$BUCKET/docs/ --exclude ".gitkeep" && \
	$(AWS) s3 sync tests/fixtures/sensitive-docs/ s3://$$BUCKET/docs/

eval:
	$(VENV)/python tests/eval/run_eval.py --stage $(STAGE)

logs:
	$(AWS) logs tail /aigw/$(STAGE)/decisions --since 10m

teardown-dev:
	@BUCKET=$$($(AWS) cloudformation describe-stacks --stack-name aigw-dev \
	  --query "Stacks[0].Outputs[?OutputKey=='DocsBucketName'].OutputValue" --output text 2>/dev/null); \
	if [ -n "$$BUCKET" ] && [ "$$BUCKET" != "None" ]; then $(AWS) s3 rm s3://$$BUCKET --recursive; fi
	sam delete --stack-name aigw-dev --no-prompts --profile $(PROFILE) --region $(REGION)

teardown-prod:
	@echo "This DELETES the production stack aigw-prod and its docs bucket."
	@read -p "Type 'delete aigw-prod' to continue: " ans && [ "$$ans" = "delete aigw-prod" ]
	@BUCKET=$$($(AWS) cloudformation describe-stacks --stack-name aigw-prod \
	  --query "Stacks[0].Outputs[?OutputKey=='DocsBucketName'].OutputValue" --output text 2>/dev/null); \
	if [ -n "$$BUCKET" ] && [ "$$BUCKET" != "None" ]; then $(AWS) s3 rm s3://$$BUCKET --recursive; fi
	sam delete --stack-name aigw-prod --no-prompts --profile $(PROFILE) --region $(REGION)

# ---- Splunk (local, Docker) ----
splunk-up:
	cd splunk && docker compose --env-file .env up -d

splunk-down:
	cd splunk && docker compose --env-file .env down

splunk-setup:
	$(VENV)/python scripts/splunk_setup.py

# Polls CloudWatch every 30 s and forwards new decision logs to Splunk HEC (Ctrl+C to stop).
forward:
	$(VENV)/python scripts/splunk_forwarder.py --stage $(STAGE)

# Local preview of the chat UI against dev (API key stays server-side). GROUP only changes the header.
GROUP ?= aigw-finance
ui:
	$(VENV)/python scripts/ui_dev.py --as $(GROUP)
