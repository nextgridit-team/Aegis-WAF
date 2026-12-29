---
category: Fixed
title: Dashboard forms use one shared field layout
---
- **One field component on every page and dialog.** `web/src/field-layout.ts` upgrades each authored label and control into the shared shape: a caption row with its contextual help button beside the label, the control, and one short hint. Help buttons sit in normal flow and no longer sit on top of the neighbouring field's border.
- **Field widths follow the content.** Number controls stay short (9 rem), and text inputs, selects and text areas stop at 40 rem instead of filling the card.
- **System log retention.** The custom hours box appears only while Custom is chosen; presets save their own value. Form actions close their form, and the AI page keeps only its final Save bar.
- **Policy editor and disabled labels.** Policy editor steps keep left-aligned names with aligned numbers, and disabled checkbox labels keep at least 4.5:1 contrast in both themes.
- **Checks.** `tests/dashboard-fields_test.py` guards the shared layout contract, and `tests/dashboard-fields-ui.cjs` renders every page, dialog and the setup form at 1440 and 390 px in light and dark, checking the component shape, help-button placement, width caps, form action placement, the Custom hours toggle and disabled-label contrast.
