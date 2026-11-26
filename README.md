# Secure AI Gateway

Inline, deterministic DLP for generative AI on AWS: every prompt and every model response passes through policy code we control (allow / redact / block), with Kimi K3 on Amazon Bedrock behind a private VPC and decisions logged to Splunk.

Beyond prompt/answer DLP, it adds two controls a network-level AI gateway can't provide:

- **Entitlement-aware retrieval:** users only retrieve the internal documents their groups are entitled to.
- **Reversible tokenization:** SSNs and card numbers reach the model only as placeholders (`<CARD_1>`); the gateway restores them in the answer only for groups allowed to see them.

Work in progress. See [PROJECT_SPEC.md](PROJECT_SPEC.md) for the build plan and [docs/architecture.md](docs/architecture.md) for the architecture, threat model and OWASP LLM mapping.

## Cost note

Interface VPC endpoints bill hourly while they exist. Tear down dev after each session (`make teardown-dev`), and keep prod up only around demos.
