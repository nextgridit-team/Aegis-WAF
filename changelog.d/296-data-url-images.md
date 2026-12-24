---
category: Changed
title: Images sent as data URLs are no longer refused
---

- **Signatures, avatars and screenshots pass by default.** Signature pads, image croppers and feedback tools send pictures as `data:image/png;base64,…` in a form field or JSON value. CRS read the URL itself as a shell command (932235, 932260), a request forgery (934170) and script (941130, 941170), so every such request was refused. The new `managed_signatures.image_confirmation` option (`on`, default, or `off`) does not count the attack rules on an argument whose whole value is one PNG, JPEG, GIF or WebP data URL with valid Base64 and content that starts like the declared type.
- **Images that carry code still block.** The decoded content is searched for script markup and for PHP, ASP and JSP code, because PHP can run a data URL it is told to include. Fewer than one in a hundred compressed images resemble code by chance and are refused as before. SVG, other types, text around the URL and images inside HTML are inspected as before.
- **Evidence.** The hits stay in the rule IDs, are listed in `image_waived_rule_ids` and add the `image_confirmed` signal.
- **Upgrade note.** On by default for every policy with managed signatures, including existing ones. An application that never expects images in fields can set `managed_signatures.image_confirmation` to `off` to restore the previous behavior. In stacked policies, `off` in any of them applies. The body limit is unchanged: at the default of 64 KiB, images up to about 45 KB fit.
