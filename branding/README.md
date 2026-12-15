# RDesktopCommander identity

![RDC app icon](exports/png/rdc-app-icon-128.png)

Candidate brand version 0.1.0. The editable VectorCraft originals in `source/` are the design authority. The exported files are derived, not hand-edited replacements. The two linked endpoints represent local and remote connections; the mark does not assert that a session is secure or authorized.

## Asset selection

| Use | Asset |
| --- | --- |
| Windows executable, installed shortcuts, taskbar | `exports/windows/rdc-app-icon.ico` |
| Linux desktop integration | `exports/svg/rdc-app-icon.svg` under the package's hicolor scalable apps directory |
| App and documentation previews | `exports/png/rdc-app-icon-*.png` |
| Light or dark surfaces | `exports/svg/rdc-mark-light.svg` or `rdc-mark-dark.svg` |
| Single-color reproduction on a light surface | `exports/svg/rdc-mark-mono.svg` |

Keep the square icon aspect ratio and transparent outer margin. Do not stretch or recolor exports independently. The plain mark needs contrasting background; the tile icon is independent of the theme.

## Versioning and update

- `VERSION` follows semantic versioning for the identity package, independent of runtime versions.
- Edit the relevant `.vectorcraft` document in VectorCraft; regenerate SVG and PNG with the installed application's native export API from the 256-point artboard. PNG scale is target pixels divided by 256. Export 16, 24, 32, 48, 64, 128, 256, and 512 px.
- Assemble the Windows ICO with Pillow from the 16, 24, 32, 48, 64, 128 and 256 px PNG frames; inspect the decoded frame sizes. No application icon is drawn in application code.
- Refresh `manifest.json` with byte lengths, SHA-256 and Git blob IDs of the exact exported/source files. VectorCraft may add timestamp metadata; byte identity across separate exports is not asserted. Review rendered pixels and source geometry, not just filenames.
- Run `node --test test/test-brand-assets.js` to verify the exact inventory and asset hashes before submitting changes. Preserve byte identity on checkout across operating systems.
- Change colors through `tokens/rdc.tokens.json` and the original editable documents in the same reviewed change. Do not duplicate theme literals in application views.
- The Windows installer and installed shortcuts use the governed ICO, the native viewport embeds the governed PNG, and Linux installs the governed SVG under hicolor. Windows PE icon resources are compiled from the same ICO using the Windows SDK resource compiler; the native Rust integration test compares all linked icon frames against the governed source. The egui theme uses the committed semantic token file. No runtime release is implied by the asset package.

## Application design contract

Use Microsoft's Windows application design guidance as the primary desktop reference and Material 3's semantic color roles as a secondary reference. The tokens use the DTCG 2025.10 interchange format. Keep the established native Rust/egui UI and its accessible control semantics.

- Preserve current Tunnel, Computer Use and Diagnostics routes; introduce Appearance/Settings only as an intentional, tested navigation change.
- Show actual connection and permission state using text plus an icon. Distinguish disconnected, unavailable, active, and revoked; do not infer authority from tunnel status or a running process.
- Theme selection: system, light, dark; persistence, restart behavior and keyboard operation must be tested. Avoid color-only state cues.
- STOP/revoke remains discoverable and distinct from closing the settings window. Exit must accurately describe whether the runtime keeps running. Never broaden permissions because of a visual redesign.
- Preserve OS window controls, sensible keyboard focus and usable layouts under text/display scaling. Test contrast for actual adjacent foreground/background roles and keyboard navigation through the rendered app.

### Candidate color checks

The following WCAG relative-luminance ratios apply to the specified sRGB pairs, not to every widget or screenshot.

| Role | Foreground | Background | Ratio |
| --- | --- | --- | --- |
| Light text | `#14273A` | `#FFFFFF` | 15.21:1 |
| Light accent | `#087A68` | `#FFFFFF` | 5.26:1 |
| Light error | `#B42318` | `#FFFFFF` | 6.57:1 |
| Dark text | `#F5F8FC` | `#14273A` | 14.28:1 |
| Dark accent | `#56DCC4` | `#14273A` | 9.00:1 |
| Dark error | `#FFB4AB` | `#14273A` | 8.96:1 |

## Acceptance

Native app integration requires real installed-executable verification with the existing MSTest/FlaUI UIA3 suite and actual OS shortcuts, not merely an SVG or a screenshot. Cover first launch, navigation, settings, theme persistence, window minimize/restore/maximize/close/reopen, keyboard focus, readable status, and protected operation cancellation. Verify distinct standard/managed installation paths and upgrade/uninstall resource cleanup. A visual review and actual Windows/Linux packaging tests remain required before release.

## References

- [Microsoft Windows application design](https://learn.microsoft.com/windows/apps/design/signature-experiences/design-principles)
- [Windows icon construction](https://learn.microsoft.com/en-us/windows/apps/design/style/iconography/app-icon-construction)
- [Material 3 theming](https://developer.android.com/codelabs/m3-design-theming)
- [DTCG Format Module 2025.10](https://www.w3.org/community/reports/design-tokens/CG-FINAL-format-20251028/)
- [freedesktop icon theme specification](https://specifications.freedesktop.org/icon-theme/)
