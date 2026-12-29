---
category: Changed
title: Split the management API core into request, application and certificate files
---
- **Management API code lives by seam.** The request identity, body decoding and error answers now live in `api_request.go`, the application area list and initial-policy helpers in `api_sites.go` and the certificate area list handlers in `api_certificates.go`, while `api.go` keeps the shared middleware, audit and transaction helpers and the legacy functions over the size limits. The move is pure: every declaration is unchanged and the API tests pass without modification.
