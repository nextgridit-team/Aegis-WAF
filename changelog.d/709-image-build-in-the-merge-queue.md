---
category: Changed
title: The application image is built and tested in the merge queue, not on every pull request
---
- **The image build runs once per merge, not on every pull request.** The `pr-image` job still
  reports on a pull request, as a skipped required check, so a pull request can enter the merge
  queue; the image build and its runtime checks run in the merge queue on the merged result. In the
  merge queue the job is skipped only for a documentation-only group, as before, and runs when the
  classification fails. The build on the default branch, releases, the nightly build and manual
  runs are unchanged.
- **Upgrade note.** No operator action; nothing published, tagged or installed changes.
