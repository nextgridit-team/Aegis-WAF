---
category: Fixed
title: Install script retries image downloads before starting Aegis
---
- **Image downloads are their own step with a few tries.** The Docker install and the restart of an installed but stopped Aegis now run `docker compose pull` for the Aegis and database images before `docker compose up`, showing the download and its rough size (about 143 MB). A temporary registry failure is tried again after short pauses, and a download failure is reported apart from a start failure.
- **No retry when it cannot help.** A missing image tag, a full disk and a Docker Hub download limit stop at once.
- **A clear message after the last try.** It names the failing registry, says that nothing is lost and prints the command that continues the installation; the Docker Hub download limit has its own sentence.
