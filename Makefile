# Secure AI Gateway: see PROJECT_SPEC.md section 9.
STAGE   ?= dev
PROFILE ?= aigw
REGION  ?= us-east-2
STACK   := aigw-$(STAGE)
VENV    := .venv/bin
AWS     := aws --profile $(PROFILE) --region $(REGION)
DOMAIN  ?= aigw.kadens-projects.com
SUBDOMAIN ?= demo
ACCESS_STACK := aigw-$(STAGE)-access

.PHONY: help hooks test lint validate build deploy-dev eval logs teardown-dev \
	splunk-up splunk-down splunk-setup forward teardown-prod upload-docs ui \
	identity-up access-up access-config access-keys access-down overview-pdf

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
	$(VENV)/cfn-lint template.yaml infra/identity.yaml infra/access.yaml

build:
	sam build --config-env $(STAGE)

deploy-dev:
	@echo "This creates BILLABLE resources in stack aigw-dev (interface endpoints bill hourly)."
	@read -p "Type 'deploy' to continue: " ans && [ "$$ans" = "deploy" ]
	sam deploy --config-env dev --profile $(PROFILE)
	@# sam deploy may reset the Verified Access parameters; re-apply them if access is up.
	$(VENV)/python scripts/ava_config.py --stage dev --if-access-up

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
	@if $(AWS) cloudformation describe-stacks --stack-name aigw-dev-access >/dev/null 2>&1; then \
	  echo "aigw-dev-access imports this stack's exports: run make access-down first."; exit 1; fi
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

# Rebuild the project overview PDF from docs/overview/overview.html (headless Windows Chrome).
overview-pdf:
	scripts/render_overview.sh Secure-AI-Gateway-Final.pdf

# ---------------------------------------------------------------- v2: Verified Access
# Identity Center groups (free). DEMO_USER_ID = your Identity Center user ID;
# DEMO_GROUPS picks memberships, e.g. DEMO_GROUPS="finance hr".
DEMO_USER_ID ?=
DEMO_GROUPS  ?= finance
identity-up:
	@read -p "Create/update the aigw-identity groups in IAM Identity Center? Type 'deploy': " ans && [ "$$ans" = "deploy" ]
	$(AWS) cloudformation deploy --stack-name aigw-identity --template-file infra/identity.yaml \
	  --no-fail-on-empty-changeset --tags Project=secure-ai-gateway Owner=kaden \
	  --parameter-overrides \
	    IdentityStoreId=$$($(AWS) sso-admin list-instances --query 'Instances[0].IdentityStoreId' --output text) \
	    DemoUserId=$(DEMO_USER_ID) \
	    DemoInEngineering=$(if $(filter engineering,$(DEMO_GROUPS)),true,false) \
	    DemoInFinance=$(if $(filter finance,$(DEMO_GROUPS)),true,false) \
	    DemoInHr=$(if $(filter hr,$(DEMO_GROUPS)),true,false)

# Billable while up: Verified Access endpoint (~$0.27/h), internal ALB (~$0.02/h + LCU),
# identitystore interface endpoint (~$0.01/h). Tear down after every session.
access-up:
	@echo "BILLABLE: Verified Access endpoint ~\$$0.27/h + ALB + identitystore endpoint (~\$$7/day if left up)."
	@read -p "Type 'deploy' to create $(ACCESS_STACK): " ans && [ "$$ans" = "deploy" ]
	$(AWS) cloudformation deploy --stack-name $(ACCESS_STACK) --template-file infra/access.yaml \
	  --capabilities CAPABILITY_IAM --no-fail-on-empty-changeset \
	  --tags Project=secure-ai-gateway Stage=$(STAGE) Owner=kaden \
	  --parameter-overrides Stage=$(STAGE) DomainName=$(DOMAIN) SubDomain=$(SUBDOMAIN) \
	    HostedZoneId=$$($(AWS) route53 list-hosted-zones-by-name --dns-name $(DOMAIN) \
	      --query 'HostedZones[0].Id' --output text | sed 's|/hostedzone/||')
	$(MAKE) access-config
	@echo "Open https://$(SUBDOMAIN).$(DOMAIN). First sign-in after a key rotation returns 403: run make access-keys and retry."
	@echo "REMINDER: make access-down when finished."

access-config access-keys:
	$(VENV)/python scripts/ava_config.py --stage $(STAGE)

access-down:
	@read -p "Type 'delete $(ACCESS_STACK)' to remove the access stack: " ans && [ "$$ans" = "delete $(ACCESS_STACK)" ]
	$(AWS) cloudformation delete-stack --stack-name $(ACCESS_STACK)
	$(AWS) cloudformation wait stack-delete-complete --stack-name $(ACCESS_STACK)
	@echo "Leftover Verified Access endpoints (expect none):"
	@$(AWS) ec2 describe-verified-access-endpoints --query 'length(VerifiedAccessEndpoints)'
	@echo "Leftover aigw ALBs (expect none):"
	@$(AWS) elbv2 describe-load-balancers --query "length(LoadBalancers[?starts_with(LoadBalancerName, 'aigw-')])"
