---
category: Changed
title: First start guides a new user from the setup code to the first application
---
- **Setup code everywhere.** The setup screen, help topic and guides call the one-time code a **setup code**; the `bootstrap_secret` file and setting names stay. A refused code answers **setup code rejected**. The setup help text keeps only the password rule and where the setup code is shown.
- **A clear first dashboard.** Without an application the dashboard shows **Add your first application**, with the main **Add application** button and the same three steps as the Applications page, instead of six empty panels and a Healthy verdict.
- **Watching is stated plainly.** An application that only watches appears in a notice at the top of the dashboard and the Applications list saying that attacks are recorded but not blocked yet, with **Start blocking** beside it.
- **Evidence.** Browser suites cover the setup wording, the empty dashboard guide and the watching notice at 1440 and 390 px in both themes, and the first-start screenshots are retaken from `tests/doc-screenshots.cjs`.
