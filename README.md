# AgentVC Java PoC

Runnable Java 17 proof of concept for **AgentVC: Efficient Selective Disclosure for AI Agent Identity in Enterprise Systems**.

The PoC implements the core mechanisms from the paper:

- SCIM-like governed AI agent record
- SCIM-to-Minimum-Disclosure Compiler
- Policy-Bound Governed Presentation Token (PB-GPT)
- constrained OAuth-style token exchange
- gateway non-amplification checks
- revocation and SCIM policy-version checks
- negative authorization tests
- local benchmark harness
- optional HTTP demo server

## Important cryptography note

This repository is a **running systems PoC**, not a production BBS+ implementation.

To keep the project dependency-free and easy to run from GitHub, the default `DemoDisclosureProofEngine` uses:

- salted claim commitments,
- Ed25519 issuer signatures,
- nonce/audience/action/resource binding,
- HMAC-signed JWT-style downstream tokens.

The proof engine is intentionally isolated behind the `DisclosureProofEngine` interface so you can replace it later with a real W3C Data Integrity BBS / BBS+ adapter. The rest of the system design, compiler, non-amplification logic, SCIM versioning, revocation checks, and negative tests remain the same.

## Requirements

- Java 17+
- Bash

No Maven, Gradle, Docker, or external libraries are required.

## Quick start

```bash
chmod +x run.sh
./run.sh demo
```

Expected result:

```json
{
  "status": "PASS",
  "flow": "SCIM -> VC issue -> PB-GPT -> constrained token exchange -> resource access",
  "resourceResponse": "knowledge access granted with policy-bound token",
  "gatewayNonAmplification": "enforced"
}
```

## Run negative security tests

```bash
./run.sh negative-tests
```

The tests verify that the gateway rejects:

- replayed presentation with a different nonce,
- wrong audience,
- broader JWT scope than the PB-GPT proves,
- stale SCIM version after entitlement patch,
- revoked credential,
- old entitlement after SCIM PATCH,
- token TTL beyond policy maximum.

Expected summary:

```json
{
  "status": "PASS",
  "passed": 7,
  "total": 7
}
```

## Run local benchmark

```bash
./run.sh bench 2000
```

The benchmark compares AgentVC gateway exchange with a full-claim JWT baseline. These numbers are local JDK-only measurements and should not be used as final paper-grade BBS+ performance results.

## Start HTTP server

```bash
./run.sh server
```

Then call:

```bash
curl http://localhost:8080/demo
curl http://localhost:8080/negative-tests
curl 'http://localhost:8080/benchmark?iterations=2000'
```

## Repository structure

```text
.
├── README.md
├── run.sh
├── Dockerfile
├── LICENSE
└── src
    └── com
        └── agentvc
            └── AgentVcDemo.java
```

## Main classes

All code is kept in one Java file for reviewability and easy GitHub upload.

| Component | Purpose |
|---|---|
| `AgentRecord` | SCIM-like governed AI agent record |
| `MinimumDisclosureCompiler` | Computes policy-correct minimum claim set |
| `CredentialIssuer` | Issues a signed credential bundle |
| `AgentWallet` | Derives a PB-GPT for a specific request |
| `TokenExchangeGateway` | Verifies PB-GPT and mints constrained JWT |
| `ResourceServer` | Validates downstream token and grants access |
| `RevocationService` | Simulates status-list revocation |
| `DemoDisclosureProofEngine` | Dependency-free demo proof engine |

## Suggested next upgrade

For a stronger research artifact, replace `DemoDisclosureProofEngine` with a production BBS+ proof engine using a W3C-compatible cryptosuite. Keep the same interface:

```java
interface DisclosureProofEngine {
    CredentialBundle issueCredential(AgentRecord agent, RevocationService revocation) throws Exception;
    PbGpt derivePresentation(CredentialBundle bundle, AgentRecord agent, CompiledDisclosure compiled, Challenge challenge) throws Exception;
    void verifyPresentation(PbGpt pbGpt, Challenge expected, PublicKey issuerPublicKey) throws Exception;
    PublicKey issuerPublicKey();
}
```

## License

Apache License 2.0.
