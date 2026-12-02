# Release evidence and provenance verification

The `Release evidence` workflow maps each generated source archive to one full Git commit. It produces:

- the source archive;
- `release-evidence.json` with file sizes and SHA-256 digests;
- `SHA256SUMS` covering the archive, locked Python requirements, SPDX SBOM, build-environment inventory, and evidence record;
- `sbom.spdx.json` for the version-pinned Python dependency set; and
- `build-environment.json` describing the GitHub-hosted Ubuntu runner, toolchain, and installed Debian packages.

For a version tag (`v*`), GitHub Actions also creates a Sigstore-backed GitHub artifact attestation for every file listed in `SHA256SUMS`. The attestation binds those names and digests to the workflow and source commit. Pull-request and manual runs do not create attestations.

## Verify a downloaded evidence bundle

Install the GitHub CLI, authenticate if GitHub requests it, and download the evidence artifact from the workflow run. From the directory containing `SHA256SUMS` and the listed files:

```bash
sha256sum --check SHA256SUMS
gh attestation verify xgtx-source-<FULL_COMMIT>.tar.gz --repo xXGAME-TIMEXx/XGTX
```

Run `gh attestation verify` for any additional file whose provenance you need to verify. Confirm that the reported repository, workflow, commit, and digest match the intended release tag before extracting or executing anything.

## Scope and limitations

The current workflow creates and attests a canonical source archive. The environment inventory records the GitHub evidence runner; it is not evidence from an independent native builder. It does not establish reproducibility or prove that previously published native binaries correspond to this source archive. Those claims require a clean Ubuntu 24.04 build on an isolated host, comparison of output hashes, and a recorded independent result.

`sbom.spdx.json` currently inventories the explorer's locked Python packages. A complete native dependency SBOM and reviewed operating-system runtime dependency list remain required before claiming complete dependency coverage.

Checksums and GitHub attestations do not replace a reviewed project license, third-party notices, wallet testing, or an external security audit.
