# Maintaining project documentation

The root README is the landing page: explain who Aegis helps, what works, what it looks like and how to start. Write it for someone who has never used a firewall: short sentences, everyday words, and a picture instead of a table. Keep technical and operational reference material in linked guides, starting with [Features and technical overview](features.md). Screenshots, measured performance and clear limitations support the product description.

## Before every release: one person reads the whole set and retakes the screenshots

One person reads the README and every guide in `docs/` from start to end as one story, checks each claim, menu name, step, default, command and number against the code or a real run, and retakes every screenshot. Do this on the release commit before tagging.

1. Correct or remove wrong statements and stale screenshots as you go. Follow [Keep claims reviewable](#keep-claims-reviewable) and record what changed in the release pull request.
2. Retake the screenshots used by the README and current guides with one command:

   ```sh
   npm --prefix tests ci
   make doc-screenshots        # builds the dashboard and runs tests/doc-screenshots.cjs
   ```

   The command serves the built dashboard bundle with made-up data (`example.com` hostnames, documentation addresses and a synthetic operator), captures the fixed filenames and viewport sizes in `tests/doc-screenshots.cjs` (`SIZES`), and reports unknown API endpoints and browser errors. Set `BROWSER_EXECUTABLE` if needed; `--out <dir>` writes elsewhere for review. Never edit a screenshot by hand or copy an older one forward without checking it still shows the interface. The [screenshot provenance](screenshots/README.md) page lists the current set and the dated evidence captures that are kept on purpose.

   Record the clip at the top of the README again after a dashboard change with one command:

   ```sh
   make demo-clip              # builds the image and runs tests/demo_clip.py
   ```

   It records the real product in a throwaway installation with made-up data and writes `docs/graphics/demo-clip-light.gif`, `docs/graphics/demo-clip-dark.gif` and `docs/graphics/demo-clip-poster.png`. It needs Docker with Compose v2, Node with the browser test dependencies, ffmpeg, ffprobe, openssl and Xvfb, uses localhost ports 80, 443 and 9090, and removes its installation afterwards; see [README graphics](graphics/README.md#demo-clip). Never edit the clip or the poster by hand.

3. Run the documentation checks:

   ```sh
   make docs-check              # links, heading anchors and unlinked pictures
   node web/scripts/build-help.mjs --check
   ```

4. Refresh dated measurements only from a fresh run on the release commit: name the commit, date, workload conditions and any goal that is not met. Do not refresh a number from a stale report or a different branch. Keep older dated reports linked as history. The README's accuracy and speed pictures, their alternative text and [README results](benchmarks.md#readme-results) must always show the same figures; change them together, and regenerate the pictures with `docs/graphics/source/readme-graphics.py` after editing its numbers.
5. Confirm `docs/README.md` still lists every guide, separates current guides from history or proposals, and that every picture under `docs/` is linked from a documentation page.

## Editorial basis

- [GitHub's README guidance](https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/about-readmes) identifies the reader's main questions: purpose, usefulness, getting started, help and maintainers. It also documents relative links and heading navigation.
- [Google's README guidance](https://google.github.io/styleguide/docguide/READMEs.html) emphasizes a short summary, usage, project status, contacts and links to detailed documentation.
- [Diátaxis](https://diataxis.fr/) distinguishes tutorials, task instructions, reference and explanation. The docs index groups Aegis guides by reader task; a getting-started guide should not need to teach the entire architecture.

## Keep claims reviewable

1. Check feature claims against the current code and interface. Label proposals explicitly and keep them out of shipped-feature lists.
2. Link the canonical Compose file rather than maintaining a second copy. Check commands, prerequisites, listener defaults and browser setup against it and the bootstrap script.
3. State encryption scope precisely: application-encrypted private keys and credentials do not imply encrypted public certificate chains, all database columns or host disks.
4. Give benchmark conditions, source revision and raw measurements. Do not imply capacity or performance parity from unmatched workloads.
5. Use real application screenshots with provenance and synthetic fixtures. Do not expose production credentials or traffic, or present test-CA issuance as public-CA verification.
6. Preserve material limits, including local versus shared flood budgets, bounded/optional response inspection and after-delivery streaming detection, optional content evidence, best-effort telemetry and database recovery boundaries.
7. Check relative links, anchors and image paths after moving content. Preserve established root README anchors where practical.

A documentation-only edit needs relevant command, link and factual review. Runtime changes require the checks in the [development guide](development.md).

For shipped changes, add a fragment in [changelog.d/](../changelog.d/README.md) instead of editing the assembled change history, update the relevant task guides and the bundled MCP skill/API contract. Keep the root README at the feature/quickstart level. Prefer the current measured report while preserving older reports as historical evidence.

## Management API reference lives in the area files

The management API reference lives only in the split area files under [docs/management-api/](management-api/README.md). The Go binary embeds those files and concatenates them at runtime for the `get_management_contract` MCP tool, so there is nothing to regenerate: make the change in the area file and commit it. Continuous integration runs `make management-api-check`, which proves the served contract equals the area files on disk.

The area files and the [agent access guide](agent-access.md) keep one sentence per line, so that changes to different sentences do not collide in git. List items keep their marker on the first line and continue on indented lines; table rows and code blocks stay on one line each. A sentence longer than 600 characters wraps at a clause boundary. `make docs-check` refuses any prose line over 600 characters in these files outside table rows and code blocks, and the served contract joins the wrapped lines again, so the text an agent reads is unchanged.
