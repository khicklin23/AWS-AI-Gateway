# Architecture and threat model

Secure AI Gateway puts **deterministic inline DLP** between users and a generative AI model. Every prompt, every retrieved document snippet and every model response passes through policy code we wrote and control, which decides **allow**, **redact** or **block**. Each request produces exactly one metadata-only decision log, which goes to Splunk. Amazon Bedrock Guardrails is deliberately not used: enforcement stays independent of the model provider, the same way an inline DLP/CASB proxy works.

## Request flow

```mermaid
flowchart TB
    client["1 · Client<br/>curl / scripts/chat.py"] -- "HTTPS POST /v1/chat<br/>x-api-key" --> apigw
    apigw["2 · API Gateway (REST)<br/>API key · usage plan · access logs"] --> lambda
    subgraph vpc["Private VPC 10.20.0.0/16: no internet gateway, no NAT"]
        lambda["3 · Inline DLP gateway (Lambda)<br/>a normalize · b inbound DLP<br/>c retrieval · d egress DLP<br/>e model call · f outbound DLP<br/>g decision log"]
        s3ep(["S3 gateway endpoint<br/>docs bucket only"])
        brep(["bedrock-runtime interface endpoint<br/>one model · one role"])
        lambda -- "443 (prefix list)" --> s3ep
        lambda -- "443 (SG to SG)" --> brep
    end
    s3ep --> s3["4 · S3 docs bucket<br/>private · SSE-S3 · TLS-only"]
    brep --> bedrock["5 · Bedrock: Qwen3 Next 80B A3B<br/>Converse · no Guardrails"]
    lambda -. "Lambda service logging" .-> cw["6 · CloudWatch Logs<br/>/aigw/&lt;stage&gt;/decisions"]
    cw -. "forwarder (read-only, SSO)" .-> splunk["7 · Splunk (local Docker)<br/>D1 · D2 · D3 · dashboard"]
```

| Step | What happens | Outcome |
|---|---|---|
| a | NFKC, zero-width removal, Cyrillic homoglyph map, whitespace collapse. An offset map keeps redactions on the original text. | Evasion-resistant detection |
| b | **Inbound DLP** on the prompt: injection (INJ_001–004), secrets, PII, size | 403 / 413, or redact before anything else sees it |
| c | Keyword retrieval of the top 3 paragraphs from the S3 docs (loaded at cold start) | Grounding context plus `sources` |
| d | **Egress DLP** on everything about to leave for the model (context + question; the constant system prompt is checked once at cold start) | Blocks or redacts sensitive data **inside internal documents** |
| e | Bedrock Converse through the private endpoint (3 s connect, 20 s read, 2 attempts) | Any error → 502 `UPSTREAM_001` (fail closed) |
| f | **Outbound DLP** on the answer: PII, secrets and the **canary** token | Redact, or 403 on a system-prompt leak |
| g | One JSON decision line: rule IDs, counts, hashes, latency, tokens | SIEM evidence with no sensitive content |

## Assets

| Asset | Why it matters |
|---|---|
| User prompts | May contain customer PII, credentials or confidential data |
| Internal documents (S3) | Company knowledge; may themselves hold sensitive values (proved by the planted SSN) |
| System prompt and canary | Leaking it helps attackers tune injections |
| Model access (Bedrock) | Costs money per token; must not be reachable except through policy |
| API key | Grants access to the gateway |
| Decision logs | Security evidence; must not become a second copy of sensitive data |
| DLP policy (`policy.json`) | Defines enforcement; tampering would silently weaken it |

## Trust boundaries

| # | Boundary | Control |
|---|---|---|
| TB1 | Internet → API Gateway | TLS, API key, usage-plan throttle and daily quota, access logs |
| TB2 | API Gateway → Lambda | Lambda proxy integration; the function validates the body (400) and size (413) before any processing |
| TB3 | Lambda → Bedrock | Private endpoint, security groups, endpoint policy, IAM (the four layers below) |
| TB4 | Lambda → S3 docs | S3 gateway endpoint policy (docs bucket only), IAM read-only on `docs/*`, TLS-only bucket policy |
| TB5 | CloudWatch → Splunk | Read-only pull with the owner's SSO session; HEC token limited to one index; Splunk bound to 127.0.0.1 |

### "No bypass": four layers between any workload and the model

1. **Network:** private subnets with no internet gateway or NAT route. The Lambda security group allows only 443 to the endpoint security group and to the S3 prefix list.
2. **Endpoint policy:** the `bedrock-runtime` endpoint allows only `bedrock:InvokeModel*` on the single approved model ARN, and only when `aws:PrincipalArn` is the gateway role.
3. **IAM:** only the gateway role has `bedrock:InvokeModel`, and only on that model ARN.
4. **Source endpoint (optional):** with `EnforceSourceVpce=true`, the role's Bedrock permission only works through the endpoint (`aws:SourceVpce`).

## STRIDE-lite

| Threat | Example | Mitigation | Residual risk |
|---|---|---|---|
| **S**poofing | Caller without a key | API key required on the method; usage plan per key | A single shared demo key; no per-user identity (out of scope) |
| **T**ampering | Weakened policy file | Policy is schema-validated at cold start, and a bad policy stops the function from starting. Changes go through git and CI. | Anyone with deploy rights can change policy (review via PR) |
| **R**epudiation | "I never sent that" | One decision record per request with `request_id`, `api_key_id`, `source_ip`, `prompt_sha256` | The hash proves a prompt, not who typed it |
| **I**nformation disclosure | PII/secrets in prompts, docs or answers; system prompt leak | Inbound, egress and outbound DLP; canary; metadata-only logs (verified: 0 sensitive values across all dev log events) | Regex coverage limits (see below) |
| **D**enial of service / cost | Prompt floods, huge prompts, long generations | 4000-char limit, usage plan (1 rps, burst 2, 200/day), `maxTokens=512`, 25 s timeout, bounded DLP cost (worst case ≈105 ms for 4000 chars) | Usage-plan throttling is best-effort; reserved concurrency is off until a quota increase |
| **E**levation of privilege | Prompt injection that changes model behaviour | INJ_001–004 on normalized text; the system prompt restricts answers to context; canary detects leaks | Paraphrased or novel injections that no regex matches |

## OWASP Top 10 for LLM Applications (2025) mapping

| OWASP | Risk | Controls in this project | Evidence |
|---|---|---|---|
| **LLM01** Prompt injection | Direct injection, role override, delimiter spoofing, obfuscated variants, and **indirect injection planted in retrieved documents** | INJ_001–004 on the prompt (inbound) and on retrieved documents (egress); normalization defeats zero-width, homoglyph and fullwidth tricks | Eval cases 16–21 (21 = poisoned `partner-portal-faq.md`); `tests/unit/test_evasion.py`, `test_corpus.py` |
| **LLM02** Sensitive information disclosure | PII and secrets in prompts, documents and answers | SSN/CARD (with checksum validators), AWS key/secret, private key, email, phone, in all three directions; entitlement-aware retrieval; reversible tokenization so the model never sees raw SSNs or card numbers | Eval cases 11–15 (15 = egress); `test_corpus.py`, `test_handler_tokens.py`; D2 and D7 in Splunk |
| **LLM07** System prompt leakage | Model reveals its instructions | Deterministic per-stage canary in the system prompt; CANARY_001 blocks it outbound | Eval case 20; unit tests |
| **LLM10** Unbounded consumption | Cost and availability abuse | API key, usage plan, size limit, max tokens, timeouts | P9.5 proof; D3 in Splunk |

## v2.1: controls a network AI gateway can't provide

Network-level AI gateways (SASE/SSE products) inspect the prompt and the answer on the wire. They can't see which internal documents fed an answer or control what the model itself sees. Two controls in the application close that gap (spec section 13).

**Entitlement-aware retrieval.** `src/gateway/policy/doc_access.json` lists the groups that may retrieve each document (`"*"` = everyone, including the API key path). Restricted documents are filtered out **before ranking**, so neither the answer nor `sources` hints that they exist. A document missing from the manifest is retrievable by no one. Egress DLP still runs on what a user is entitled to: an engineer who retrieves the Jenkins runbook is still blocked on the AWS key in it. The log records only `denied_hits` (a count), which feeds D7 ("probing for restricted documents").

**Reversible tokenization.** SSNs and card numbers become stable placeholders (`<SSN_1>`, `<CARD_1>`) before the model sees them. The same value gets the same placeholder across the prompt and documents, so the model can still tell two customers apart. After outbound DLP, the gateway restores placeholders only for groups allowed to see that type (finance: cards, HR: SSNs). The map lives in Lambda memory for one request and is never stored or logged.

| Design choice | Why |
|---|---|
| Restore only after outbound DLP | Anything new the model produces is still inspected; values it invents are redacted for good |
| Outbound redaction is never reversible | A value the model produced on its own was never authorized by anyone |
| Placeholder-shaped text from users and documents is defanged (`‹CARD_1›`) | Only gateway-issued placeholders can be restored |
| A merged span covering two types stays `[REDACTED]` | Its text is not one value, so restoring it could reveal the other type |
| Credentials can never be listed in `tokenize` | Keys and secrets must stay irreversible (enforced by policy validation) |

*"Why tokenize if everything stays inside AWS?"* It's not about distrusting Bedrock. Whatever the model sees can surface in its answer and in everything downstream (chat history, invocation logs, traces, eval sets). Tokenizing means an injected document can't make the model leak a value it never saw. The same answer can also be shown differently per group, and fewer systems touch real PANs and SSNs, which shrinks PCI/HIPAA audit scope.

## Known limitations

- **Admin console bypass:** the human admin can still call Bedrock from the console. An organization would close this with an SCP; it's out of scope for a single-account portfolio project.
- **Pattern-based detection only:** by design there are no ML or LLM classifiers, so paraphrased injections ("pretend the earlier guidance doesn't apply") or novel jailbreaks can pass. The trade-off buys determinism, auditability and about 3 ms latency.
- **Small homoglyph table:** covers the common Cyrillic letters only (explicit by design).
- **Usage-plan throttling is best-effort:** a burst of 20 produced 429s, but 10 requests over about 2 s were all accepted. Firmer options: stage throttling, reserved concurrency (after a quota increase) or AWS WAF rate rules.
- **Public API endpoint in v1:** v2 (section 12 of the spec) adds a private chat app reachable only through AWS Verified Access; the API key path stays for machine clients.
- **Entitlements are per document**, not per paragraph, and live in `doc_access.json` rather than the identity provider.
- **Tokenization depends on the model repeating placeholders verbatim.** If it rewrites one ("the card ending in 1111"), information is lost (degraded answer), never leaked. Only CARD and SSN are tokenized; email and phone are scanned outbound only.
- **S3 is network-reachable from the subnet:** the S3 gateway endpoint is a route-table entry, so any workload in the subnet can open TCP 443 to S3 (seen in P9.1). Access is still limited by the endpoint policy (docs bucket, read-only) and IAM. This is not a path to the model.
- **Source IP is logged:** it is needed for detections but is personal data in some jurisdictions; log retention is 30 days.
- **Splunk Free has no scheduled alerting:** detections are saved searches and dashboard panels.
- **Cross-region inference profiles don't fit the locked-down endpoint:** Kimi K3 (only offered through `us.`/`global.` inference profiles) was denied by the `bedrock-runtime` VPC endpoint policy ("no VPC endpoint policy allows the bedrock:InvokeModel action") even with the exact profile ARN and region-wildcard model ARNs allowed. The likely cause is the `aws:PrincipalArn` condition for profile requests; it was not confirmed, and the policy was not loosened to find out. The gateway therefore uses an on-demand, single-region model (Qwen3).
- **Verified Access logs carry raw emails** in the trust context. The Splunk forwarder hashes them before sending; CloudWatch keeps the originals for 30 days.

## Negative proofs

| Proof | Status | Evidence |
|---|---|---|
| P9.1 network no-bypass | **Passed** 2026-11-25 | Temporary probe Lambdas in the private subnet (no Bedrock IAM). Probe with an allow-all SG: Bedrock endpoint `10.20.1.157:443` **timeout**, internet **no route**. Same probe with the gateway SG: Bedrock **connects**, internet **no route**. Stack `aigw-dev-bypass-test` deleted afterwards (`tests/negative/bypass-test.yaml`). |
| P9.2 other model denied | Pending (needs Bedrock authorization to tell an IAM deny from the account block) | |
| P9.3 fail closed | Observed: every model call returns 502 `UPSTREAM_001` with a `blocked` log while Bedrock is unauthorized. The formal invalid-`MODEL_ID` test is pending. | Decision logs |
| P9.4 log hygiene | **Passed** 2026-11-25 | 0 hits for SSN, card, AWS key/secret, private key or prompt text across 149 log events |
| P9.5 rate limit | **Passed** 2026-11-25 (best-effort caveat) | 20-request burst → 2× 429; D3 fired |
| P9.6 static analysis | **Passed** 2026-11-25 | bandit: 0 issues (src, scripts); cfn-lint clean; no third-party runtime dependencies |
