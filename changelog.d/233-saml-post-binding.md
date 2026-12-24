---
category: Changed
title: SAML sign-in through the POST binding is no longer blocked as XSS
---

- **SAML messages pass by default.** The Base64 inspection decodes `SAMLResponse` and `SAMLRequest`, and CRS then scored the XML envelope as XSS (941130 matches the word `xmlns`, 941100 reports the XML declaration), so every sign-in was refused with 403. When a strict parser confirms a SAML 2.0 message, the XML declaration and the known namespace declarations are left out of the inspected text.
- **No rule is waived.** Every detector still runs on the rest of the message. Messages with a document type, a comment, a processing instruction, a foreign namespace, a reference outside the message, or an XSLT or XPath transform are not confirmed and are inspected whole, as before.
- **Evidence.** The arguments are listed in `saml_confirmed_fields` and add the `saml_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. Set `managed_signatures.saml_confirmation` to `off` to restore the previous behaviour.
