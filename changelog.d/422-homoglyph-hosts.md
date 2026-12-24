---
category: Added
title: URL hosts written in Unicode enclosed alphanumerics
---

- **Homoglyph URL hosts.** A host name written in circled Latin letters or fullwidth alphanumerics normalizes to an ordinary ASCII host under IDNA mapping, so a URL fetch with such a host works at the resolver while host-based and SSRF patterns see no recognizable host. Detection pack rule 600100 (`homoglyph-hosts.conf`) scores a homoglyph in a URL's authority (after a scheme or `www.`, before the first path separator — homoglyphs in an ASCII host's path or query do not count) or a bare dotted host of homoglyph letter labels, in query, form, JSON and XML values. Circled digits (list markers), parenthesized letters and mathematical alphanumeric symbols are not IDNA-mapped and do not match.
