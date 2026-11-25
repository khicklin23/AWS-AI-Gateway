# Secure AI Gateway

Inline, deterministic DLP for generative AI on AWS: every prompt and every model response passes through policy code we control (allow / redact / block), with Qwen3 on Amazon Bedrock behind a private VPC and decisions logged to Splunk.

Work in progress. See [PROJECT_SPEC.md](PROJECT_SPEC.md) for the build plan and [docs/architecture.md](docs/architecture.md) for the architecture, threat model and OWASP LLM mapping.

## Cost note

Interface VPC endpoints bill hourly while they exist. Tear down dev after each session (`make teardown-dev`), and keep prod up only around demos.
