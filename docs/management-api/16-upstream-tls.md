## Verified upstream TLS and diagnostics

Site writes accept `upstream_tls:{server_name:"backend.internal",trusted_certificates_pem:"-----BEGIN CERTIFICATE-----..."}`.
The server name overrides TLS SNI/hostname verification only; it does not alter the HTTP Host header.
Trusted public CA certificates or explicit server-certificate pins augment normal system trust for this host.
Private keys are rejected; verification remains enabled.
Omission on PUT preserves stored trust; `{}` explicitly clears it.
Trust changes are live-protection mutations and require the usual exact simulation receipt for agents.

`POST /upstreams/test` requires Configuration scope and accepts `{upstream:"https://backend.internal:8443",upstream_tls:{...},host_header:"public.example.com"}`.
It makes a bounded GET from the current replica with no application credentials and no redirects, without saving configuration.
The probe never honors `HTTP(S)_PROXY` and refuses link-local (including cloud metadata endpoints), multicast and unspecified destinations — as URL literals and after DNS resolution — with `stage:"refused"`; private and unique-local addresses remain probeable because they are the normal upstream topology.
Result fields: `reachable`, optional HTTP `status`, `stage`, plain-language `message`, `tls_verified`, and `duration_ms`.
A reachable HTTP401/403/5xx is different from DNS/TLS/network failure.
Maximum four tests concurrently per replica, eight-second request timeout; probes are audited without URL paths/certificate contents.
See [upstream connections](../upstreams.md).

