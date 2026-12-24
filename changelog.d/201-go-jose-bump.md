---
category: Security
title: go-jose bumped to v4.1.9, closing three reachable vulnerabilities on the OIDC sign-in path
---

- **The JOSE library behind OIDC sign-in is patched.** `govulncheck` reported three vulnerabilities the code reaches through the application-access OIDC verifier (`finishOIDC` → `IDTokenVerifier.Verify`), all in `github.com/go-jose/go-jose/v4` v4.1.4: GO-2026-6810 (denial of service parsing JWKs with RSA keys), GO-2026-6812 (stack exhaustion parsing deeply nested JSON) and GO-2026-6813 (panics in JSON parsing and CBC-HMAC processing). An OIDC provider's discovery or JWKS response, or a token presented at sign-in, reaches those parsers. The module is bumped to v4.1.9, which fixes all three plus five further upstream advisories (JWK thumbprint RSA validation, embedded unexported JSON fields, header presence detection, RSA size limits in certificate verification, and JWE/JWS recipient and signature caps) and restores `OpaqueSigner` support for unrecognized public key types lost in v4.1.5. `govulncheck ./...` now reports zero reachable vulnerabilities.
- **Upgrade note.** No configuration change and no Aegis API or behavior change; rebuilding the image picks up the patched library. Operators running the previous build should upgrade, since the affected path is the public sign-in flow.
