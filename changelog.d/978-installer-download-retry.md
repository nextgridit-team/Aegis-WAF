---
category: Fixed
title: The installer tries a download again after a short server or connection failure
---
- **A short server or connection failure no longer ends the installation.** Both download steps now try up to four times with a growing pause (1, 2 and 4 seconds) when the server answers 5xx, 429 or 408, or when the connection fails. Answers such as 404 still stop at once. The same loop serves curl and BusyBox wget, which has no retry option of its own.
- **No partial file is used or left behind.** Each attempt downloads to a temporary file beside the destination, and only a completed download is moved into place.
- **The failure message names the cause.** After the last attempt the installer separates a server problem ("try again in a few minutes") from a failed connection ("check your network connection"), and a 404 says the file does not exist for that version. The version check download reports the same reasons.
- **Tested with the stand-in tool harness.** New self-tests cover success after two 503 answers for the file and document downloads and for curl and wget, every attempt failing with the growing pause checked, connection failures, and a 404 and other client errors that are not tried again; the cluster app.yaml download is covered too.
