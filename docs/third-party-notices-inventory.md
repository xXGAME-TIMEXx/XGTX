# Third-party notices inventory

This is an evidence inventory, not a license selection or legal opinion. Do not add a new top-level project license merely because it appears convenient.

| Component | Current evidence | Required follow-up |
| --- | --- | --- |
| Native Monero-derived source | Complete release source archive is described as containing its existing LICENSE and third-party notices | Extract an exact file inventory from the canonical release source and have the owner/counsel confirm redistribution obligations |
| Native runtime archive | Runtime checksum and internal manifest are published | Map every binary/library to the canonical source commit and native dependency inventory |
| Explorer Python dependencies | Version-pinned requirements and SPDX evidence workflow | Confirm package license fields and retain their notices in redistributed bundles |
| Wallet UI release | Published archive and checksum | Inventory bundled source, libraries, fonts, icons, and notices against its exact release hash |
| Repository images/branding | `assets/xgtx-banner.png` and `assets/xgtx-logo.png` | Owner confirms authorship or redistribution rights |
| GitHub Actions | External actions are commit-pinned | Retain action/license references in build documentation where redistribution requires it |
| Ubuntu packages | Build-environment inventory records installed Debian packages | Generate the native runtime dependency/license list on the clean builder |

## Completion procedure

1. Select one canonical source commit and exact release artifacts.
2. Generate machine-readable dependency inventories for native, Python, JavaScript, and OS runtime components actually present.
3. Collect license identifiers, copyright notices, and required attribution text.
4. Resolve unknown, custom, incompatible, or missing licenses before redistribution.
5. Have the owner or qualified counsel select/confirm the top-level project license and notices.
6. Record the reviewed inventory hash with the release evidence.

Until that review is complete, preserve all inherited license and notice files and make no claim that the repository has a newly selected license.
