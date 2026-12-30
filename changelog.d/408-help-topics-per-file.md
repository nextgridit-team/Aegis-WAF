---
category: Changed
title: Help topics are one file per topic and combined at build time
---
- **Each help topic lives in its own file.** The help catalogue is now one JSON file per topic under `web/src/help-topics/`, ordered by the numeric prefix of the filename, and `web/scripts/build-help.mjs` combines them at build time into the generated `web/src/help-topics.json` the dashboard bundle and the browser tests read. Adding or editing a topic no longer edits a single shared catalogue file.
- **No visible change.** The generated help page, the dashboard bundle and its styles are byte-identical to the previous build; `docs/glossary.md` changes only its link to the source directory. The combined catalogue is ignored by git and by the Docker build context, and `node web/scripts/build-help.mjs --check` now also refuses a stale combined catalogue.
