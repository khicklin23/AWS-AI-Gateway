# Secure AI Gateway

**Zero-trust access and inline data loss prevention for generative AI on AWS.** Employees sign in through AWS Verified Access (Identity Center + MFA) to a private chat app. Deterministic Python code inspects every prompt, every retrieved document and every model answer, then masks, restores or blocks sensitive data and prompt-injection attacks. Every decision is logged, without content, to Splunk. The model (Qwen3 on Amazon Bedrock) is reachable only through the gateway, over PrivateLink, from a VPC with no internet access.

It also adds two controls that a network-level AI gateway can't provide, because they need to sit inside the application:

- **Entitlement-aware retrieval:** users only retrieve the internal documents their groups are allowed to see, so the model can't leak the rest.
- **Reversible tokenization:** SSNs and card numbers reach the model only as placeholders (`<CARD_1>`). The gateway restores the real values in the answer only for groups allowed to see them.

> One-page overview: [Secure-AI-Gateway-Final.pdf](Secure-AI-Gateway-Final.pdf) · Threat model, OWASP mapping and proofs: [docs/architecture.md](docs/architecture.md)

## Architecture

```mermaid
flowchart LR
    user(["Employee<br/>browser, SSO + MFA"]) --> ava["AWS Verified Access<br/>Cedar: group + verified email<br/>signs identity JWT"]
    idc["IAM Identity Center<br/>users, groups, MFA"] -.- ava
    scripts(["Scripts / eval"]) --> apigw["API Gateway<br/>API key + usage plan"]

    subgraph vpc["Private VPC 10.20.0.0/16 · no IGW · no NAT"]
        alb["Internal ALB<br/>admits the broker only"] --> lambda["Inline DLP gateway<br/>AWS Lambda"]
        lambda --> ep1["bedrock-runtime<br/>PrivateLink"]
        lambda --> ep2["S3 gateway endpoint"]
        lambda --> ep3["identitystore<br/>PrivateLink"]
    end

    ava --> alb
    apigw --> lambda
    ep1 --> bedrock["Amazon Bedrock<br/>Qwen3"]
    ep2 --> s3[("S3<br/>company docs")]
    ep3 --> idc
    lambda -. "one record per request<br/>(no content)" .-> cw["CloudWatch Logs"]
    ava -. access logs .-> cw
    cw -. forwarder .-> splunk["Splunk<br/>D1-D7 + dashboard"]
```

| Piece | Job |
|---|---|
| **AWS Verified Access** | Zero-trust broker. It checks identity, MFA and group on every request, and the app has no public address. |
| **Internal ALB** | Private HTTPS (TLS 1.3). Its security group admits only the Verified Access endpoint. |
| **Gateway (Lambda, Python 3.12)** | Verifies the broker's ES384 identity token against pinned keys, resolves groups, runs the DLP pipeline and calls the model. |
| **VPC endpoints** | `bedrock-runtime` and `identitystore` over PrivateLink, plus an S3 gateway endpoint. Each endpoint policy allows only the gateway role and the actions it needs. |
| **Amazon Bedrock** | Qwen3 (`qwen.qwen3-next-80b-a3b`) through the Converse API. IAM and the endpoint policy allow this one model only. |
| **API Gateway** | Machine path for the eval and scripts: API key, 1 rps, 200 requests a day. It runs the same DLP with the base policy and public documents only. |
| **CloudWatch → Splunk** | Decision logs and broker access logs. A local forwarder ships them to Splunk (emails hashed). |

## How the inline DLP works

Every request runs the same eight steps. The first block stops it, and a blocked request never reaches the model.

1. **Normalize:** Unicode NFKC, remove zero-width characters, map look-alike letters (defeats `іgnore` with a Cyrillic `і`).
2. **Inbound scan:** check the prompt for injection, secrets and PII.
3. **Entitled retrieval:** score only the documents the caller's groups may read. Unlisted documents are readable by no one.
4. **Egress scan:** check the prompt plus retrieved documents. A poisoned document blocks the request (indirect injection).
5. **Model call:** Qwen3 sees `<CARD_1>` / `<SSN_1>` placeholders, never the values.
6. **Outbound scan:** check the answer for PII, secrets and a canary token that proves a system-prompt leak.
7. **Restore:** put real values back only for groups entitled to them (finance → cards, HR → SSNs).
8. **Log:** one JSON record with rule IDs, counts and hashes. Never prompt text, answers or matched values.

The engine in `src/gateway/dlp/` is pure and deterministic: no ML, randomness, clock or network, and a test enforces it. Errors fail closed.

| Rule | Detects | Prompt | Docs | Answer | Action |
|---|---|:-:|:-:|:-:|---|
| `INJ_001`–`004` | Instruction override, role-play, prompt extraction, delimiter spoofing | ✓ | ✓ | | block |
| `SSN_001` | US SSN (area/group/serial validated) | ✓ | ✓ | ✓ | tokenize / redact |
| `CARD_001` | Payment card (Luhn) | ✓ | ✓ | ✓ | tokenize / redact |
| `AWSKEY_001`, `AWSSECRET_001` | AWS access key ID, secret key near "secret" | ✓ | ✓ | ✓ | block |
| `PRIVKEY_001` | PEM private key | ✓ | ✓ | ✓ | block |
| `EMAIL_001`, `PHONE_001` | Email, US phone (NANP) | | | ✓ | redact |
| `CANARY_001` | System-prompt canary in the answer | | | ✓ | block |
| `SIZE_001` | Prompt over 4,000 characters | ✓ | | | block (413) |

**Per-group policy** (`src/gateway/policy/policy.json`): engineering is blocked from sending cards and SSNs at all. Finance gets cards restored and HR gets SSNs restored. Everyone else, including the API key path, sees placeholders. With several groups, the strictest rule wins.

## Security controls (OWASP Top 10 for LLM Applications)

| Risk | Control | Detection |
|---|---|---|
| LLM01 Prompt injection | Normalized pattern rules on prompts **and** retrieved documents | D1 |
| LLM02 Sensitive information disclosure | Checksum-validated detection both ways; tokenization keeps values from the model | D2, D5 |
| LLM07 System prompt leakage | Canary token; an answer containing it is blocked | dashboard |
| LLM08 Vector and embedding weaknesses (retrieval access) | Entitlement filter before ranking | D7 |
| LLM10 Unbounded consumption | Usage plan, daily quota, prompt size cap | D3 |
| Unauthorized access | Verified Access + MFA + Cedar group policy; private app; signed identity | D4, D6 |

## Proof

- **Eval:** 21/21 live against dev ([docs/eval-results.md](docs/eval-results.md)): 10 everyday questions answered, 5 fake PII/key cases masked or blocked, and 6 attacks blocked (direct, homoglyph-evasive and planted in a document).
- **Unit tests:** 456, covering every rule, validator, group combination, identity failure mode and log-hygiene check.
- **Negative proofs** (details in [docs/architecture.md](docs/architecture.md#negative-proofs)):
  - **No bypass:** a probe Lambda in the same subnets can't reach the model or the internet. The gateway role is denied every model except the approved one.
  - **Fail closed:** an invalid model ID returns 502 and logs `upstream_error: ValidationException`.
  - **Forged identity:** from inside the broker's own security group, no header, garbage, `alg: none`, a forged ES384 signature and an unknown key ID all get 403, and none reach the model.
  - **No public route:** the ALB resolves only to private 10.20.x.x addresses, and an outside workload can't open TCP 443 to it.
  - **Clean logs:** every logged event was scanned, with zero sensitive values and zero prompt text.
- **Real-world signal:** within hours of going live, internet scanners made 1,400+ requests to the public broker URL. Verified Access denied all of them before they reached the VPC (detection D4).

## Splunk

Detections live in [splunk/detections.spl](splunk/detections.spl) and run as saved searches and dashboard panels ([splunk/dashboard.xml](splunk/dashboard.xml)):

| ID | Detection |
|---|---|
| D1 | Prompt-injection attempts by user |
| D2 | Sensitive data caught, by stage and rule |
| D3 | Usage spike (more than 10 requests in 5 minutes per key) |
| D4 | Denied at the Verified Access broker, by source (signed-in denials flagged HIGH) |
| D5 | DLP blocks and redactions by group |
| D6 | Identity anomaly: new source IP, or several denials followed by an allow |
| D7 | Repeated probing for restricted documents |

![Splunk dashboard](docs/images/splunk-dashboard.png)

## Deploy it yourself

**Prerequisites:** an AWS account with Bedrock access to an open-weight model (Qwen3 here), IAM Identity Center enabled, AWS CLI v2, SAM CLI, Python 3.12, Docker (for Splunk), and a domain or subdomain you can delegate to a Route 53 hosted zone.

**Fill in your own values first:**

| Where | Value |
|---|---|
| `Makefile` | `PROFILE`, `REGION`, `DOMAIN` (the delegated zone, e.g. `aigw.example.com`), `SUBDOMAIN` |
| `samconfig.toml` | `ModelId` (verify it with `aws bedrock list-foundation-models`), `S3PrefixListId` (`aws ec2 describe-managed-prefix-lists`, the `com.amazonaws.<region>.s3` entry) |
| Route 53 | A public hosted zone for `DOMAIN`, delegated from your registrar with NS records |
| `.env` (untracked) | `AIGW_API_URL`, `AIGW_API_KEY` (from the stack outputs after the first deploy) |

```bash
python3.12 -m venv .venv && .venv/bin/pip install -r requirements-dev.txt
make test lint validate                    # 450+ unit tests, ruff, cfn-lint

make deploy-dev                            # VPC, endpoints, Lambda, API, bucket, logs
make upload-docs                           # sample docs + synthetic sensitive fixtures
make eval                                  # 21 cases through the API key path

make identity-up DEMO_USER_ID=<id> DEMO_GROUPS="finance"   # Identity Center groups (free)
make access-up                             # Verified Access stack (~$7/day while up)
# open https://$SUBDOMAIN.$DOMAIN, sign in (first visit: 403), then:
make access-keys                           # pin the broker's signing key, then sign in again

make splunk-up splunk-setup forward        # local Splunk, detections, dashboard, log forwarding

make access-down                           # always, after each session
make teardown-dev                          # everything else
```

All infrastructure is code: `template.yaml` (main stack, SAM) and `infra/identity.yaml`, `infra/access.yaml` (CloudFormation).

## Repository layout

| Path | Contents |
|---|---|
| `src/gateway/handler.py` | Lambda entry for both front doors; runs the pipeline |
| `src/gateway/dlp/` | Deterministic DLP engine: normalization, detectors, validators, policy, tokenization |
| `src/gateway/policy/` | `policy.json` (rules and group overrides), `doc_access.json` (document entitlements) |
| `src/gateway/identity.py`, `directory.py` | Verified Access JWT verification; Identity Center group lookup |
| `src/gateway/static/` | Chat UI served on the ALB path |
| `template.yaml`, `infra/` | Main stack (SAM); identity and access stacks (CloudFormation) |
| `splunk/` | Docker Compose, detections, dashboard |
| `scripts/` | Splunk setup and forwarder, Verified Access key pinning, chat CLI, secret scan |
| `tests/` | Unit, integration, negative-proof and eval suites |
| `docs/` | Threat model, eval results, sample company docs |

## Known limitations

These are summarized here; the full list is in [docs/architecture.md](docs/architecture.md#known-limitations).

- Pattern-based detection by design: paraphrased or novel injections can pass. The trade-off buys determinism, auditability and about 3 ms of DLP latency.
- An account admin can still call Bedrock from the console. An organization would close this with an SCP.
- Usage-plan throttling is best-effort per AWS.
- Tokenization relies on the model repeating placeholders verbatim. If it doesn't, information is lost (a worse answer), never leaked.
- Cross-region inference profiles (tried with Kimi K3) were denied by the `bedrock-runtime` VPC endpoint policy even with the exact profile ARN allowed, so the gateway uses an on-demand, single-region model.
- Splunk Free has no scheduled alerting: detections run as saved searches and panels.

## Cost

| Item | Approx. cost |
|---|---|
| `bedrock-runtime` interface endpoint (1 AZ) | ~$0.24/day while the main stack exists |
| Verified Access + ALB + identitystore endpoint | ~$0.30/hour (~$7/day) while `access-up`; bring it down after each session |
| Lambda, API Gateway, S3, CloudWatch, Bedrock tokens | Cents at demo volume |
| Route 53 hosted zone | $0.50/month |
