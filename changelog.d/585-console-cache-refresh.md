---
category: Fixed
title: Console page and assets no longer keep showing an old build behind a CDN
---
- **Console caching.** The console page is served with `Cache-Control: no-cache` and references `app.js` and `style.css` by content-hash paths, so a new build never mixes its page with another build's files. Console files carry content ETags and explicit `Cache-Control` and answer a matching `If-None-Match` with 304; the plain asset paths stay `no-cache`.
- **Upgrade note.** When first updating a deployment behind a CDN or caching proxy to this version, purge the console's cached files once and reload the page. Existing security headers and the Content Security Policy are unchanged.
