---
category: Security
title: Theme CSS origin rule covers every stylesheet URL load
---

- **Every url() load follows the declared hosts.** A theme-css declaration's `import_hosts` governs every `url()` token in a confirmed stylesheet — background, font, cursor, list-style, border-image and content images, filters and masks — not only the target of an `@import`: each must be relative (same-origin) or an absolute `http`/`https` URL naming a host the declaration lists, with every unreadable shape keeping the rule's weight, exactly as `@import` targets already were.
- **Image function strings follow the same rule.** The browser resolves a string inside `image()` or `image-set()` as an image URL, so those members are held to the same relative-or-declared-host rule as `url()` targets.
- **Upgrade note.** A theme save whose stylesheet loads remote images, fonts or cursors from a host outside the declaration's `import_hosts` keeps rule 941170's weight; add the host to the declaration or serve the asset same-origin. No configuration change is needed otherwise, and relative loads behave as before.
