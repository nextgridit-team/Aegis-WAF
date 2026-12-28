---
category: Changed
title: Dashboard styles use one design token set for light and dark themes
---
- **One token set for the console.** Colours, type sizes (12 to 28 px), spacing, radii, elevation, control heights and motion durations are defined once on `:root` and redefined for `:root[data-theme="dark"]` in `web/src/style.css`; component rules reference only tokens and the per-component dark overrides are gone.
- **Contrast verified in both themes.** Every text token clears 4.5:1 and every non-text UI token 3:1 against every surface and status tint; the muted text, placeholder and disabled-label colours that sat below the threshold are fixed.
- **Font stack named honestly.** The unshipped Inter declaration is removed and the system sans stack is used; the help page uses the same stack.
- **Distinct navigation icons.** Each navigation destination, including Certificate authorities, has its own outlined icon instead of sharing six.
- **Token self-test.** `tests/dashboard-tokens_test.py` (run by `go test ./...` through `tests/dashboard_tokens_test.go`) fails if a colour or size literal returns to component CSS, if a contrast pair drops below its threshold, if a font is declared without being shipped, or if two navigation entries share an icon.
