# Development notes

See [CONTRIBUTING.md](../CONTRIBUTING.md) for how to build, test and send changes.

## Repository layout

```
cmd/mimefence/           service entry point
internal/adapter/milter/ Postfix Milter adapter
internal/message/        MIME parsing and content extraction
internal/inspect/        deterministic detection pipeline
internal/classifier/     optional classifier interface (onnx backend)
internal/policy/         external-only and verdict policy
internal/verdict/        structured verdict model
internal/config/         configuration loading
internal/telemetry/      metrics and safe logging
models/                  pinned model artefacts (separate licences)
configs/                 example configuration
packaging/systemd/       systemd unit, sysusers, tmpfiles and hardening
packaging/dovecot/       optional Sieve quarantine rule
testdata/                sanitized fixtures (benign, attacks, attachments)
docs/                    design, plan, integration guides
```

The inspection core must be callable without Postfix or an MTA.

## Continuous integration

`.github/workflows/ci.yml` runs on pushes to `main` and on pull requests:

- `core`: CGO-disabled build, vet and tests.
- `onnx`: installs ONNX Runtime 1.30.0 and runs the ONNX-tagged tests with the
  race detector, including the real Fortress-XS model test.
- `licences`: runs `packaging/release/licence-check.sh`, builds the packages
  with `packaging/release/build.sh`, and checks the SBOM and `SHA256SUMS`.
- `reproducible`: builds the packages twice at different paths and times and
  checks that the two `SHA256SUMS` files match.

## Licences and SBOM

`packaging/release/licence-check.sh` checks that the project (`Apache-2.0`),
the Go standard library, every Go module in the `mimefence` binary and the
external components in `packaging/release/external-components.tsv` use an
allowed licence (`Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`,
`0BSD`). It fails on any other or unknown licence. The release build runs it
before it builds any package. The `onnx` CI job also checks the licence text
in the ONNX Runtime tarball and the licence field in the Fortress-XS model
card.

`packaging/release/sbom.sh VERSION OUTPUT` writes a CycloneDX 1.5 SBOM for the
`mimefence` binary. The output lists the project, the Go standard library, the
Go modules and the external components (Fortress-XS and ONNX Runtime) with
their licence identifiers. The timestamp comes from `SOURCE_DATE_EPOCH`, so
the same commit gives the same SBOM. `build.sh` writes it to
`dist/mimefence_<version>.cdx.json`, adds it to the release archives and
Debian packages, and includes it in `SHA256SUMS`.

## Reproducible builds

The same commit, version, Go toolchain and `dpkg-deb` give byte-identical
package files. `packaging/release/build.sh` sets the time stamp from the last
commit (`SOURCE_DATE_EPOCH`), strips file paths with `-trimpath`, turns off Go
VCS stamping with `-buildvcs=false`, and writes sorted tar entries and
uncompressed gzip headers. The version, commit and date in the binary come
from the build flags.

Check it locally with:

```bash
packaging/release/reproducible-check.sh v0.1.0
```

The script builds once from the tree and once from a copy at another path with
different file times and time zone. It exits 0 when both builds write the same
`SHA256SUMS`. CI runs the same check in the `reproducible` job.

## Version

```bash
mimefence version
mimefence version --json
```

Build metadata can be set with `-ldflags "-X main.buildVersion=... -X main.buildCommit=... -X main.buildDate=..."`.
Without those flags, the command uses the commit from the release `.deploy-version.json` when the deploy tool provides it, then the Go VCS revision from a git checkout.

## Releasing

1. Check that CI is green on `main`.
2. Push a tag from `main`, for example:

   ```bash
   git tag -a v0.1.0 -m "MIMEFence v0.1.0"
   git push origin v0.1.0
   ```

3. `.github/workflows/release.yml` tests and installs the package, then creates a
   **draft** release with archives, `.deb` packages, the CycloneDX SBOM and
   `SHA256SUMS`.
4. Edit the notes on GitHub and publish the draft.

A tag with a suffix, such as `v0.1.0-rc1`, is marked as a pre-release. To build
the same files locally, run `packaging/release/build.sh v0.1.0`; they go to
`dist/`.
