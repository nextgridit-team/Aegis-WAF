---
category: Changed
title: Dashboard files are built, not stored in the repository
---
- **Built where they are needed.** `internal/app/assets/app.js`, `style.css`, `help.css`, `help.html` and `index.html` are no longer tracked. `make dashboard` builds them from the locked `web/package-lock.json` packages, and the Docker build generates them itself, so dashboard changes no longer conflict in generated files.
- **Placeholder for source builds.** A fresh copy without Node builds, vets and tests with Go and serves a small placeholder page that names `make dashboard`. The image verification refuses a release image that contains or serves the placeholder.
- **Files that stay.** The sources under `web/`, the placeholder page and its stylesheet and the generated `docs/glossary.md` remain committed. See [Dashboard assets](docs/development.md#dashboard-assets) for which files are generated and which stay in the repository.
