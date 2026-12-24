---
category: Added
title: Detect LDAP extensible-match and nested-negation filter injection
---

- The detection pack's LDAP filter rules gain three scoring rules: an extensible-match assertion (`attribute[:dn]:<dotted OID or rule name>:=value` — the shape `userPassword:2.5.13.18:=x`), an injected filter fragment (a wildcard or branch operator directly followed by a parenthesis, together with a nested negation `(!(` or an `objectclass=*` filter, in either order), and the same fragment shapes in their percent-encoded form — which is what multipart and JSON parts carry when a client URL-encodes a filter and no layer decodes it there. Times, host:port pairs, bare OIDs in documentation, Pascal's `x:=`, arithmetic like `3*(2+1)` and character-by-character percent-encoding documentation do not match. The signed feed is rebuilt.
