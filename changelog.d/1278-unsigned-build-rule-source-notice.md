---
category: Fixed
title: A development build reports its unsigned rule release calmly
---
- **The rule source no longer reports an error on a fresh development build.** When the official channel still serves this build's own unsigned rule release, the sync installs nothing and the source shows the calm notice "the rules in this build are newer than the last signed release" at Info level, beside its last signed sync as well; the scheduler no longer logs an ERROR on first start.
- **Signature enforcement is unchanged.** An unsigned descriptor that differs from the build's own release, an unsigned descriptor on a build whose embedded release is signed, and a wrong signature all remain errors; no unsigned release is ever installed. The bundled image catalogue stays the protection in force until the next signed release syncs.
- **Finished releases are unchanged.** A fresh installation of a signed release verifies the signed descriptor and syncs with an empty notice, no error and a recorded last success.
- **Upgrade note.** Schema 75 adds the `notice` column on `rule_feeds` with an empty default; the migration is additive and no operator action is required.
