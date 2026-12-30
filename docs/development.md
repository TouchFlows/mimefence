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
   **draft** release with archives, `.deb` packages and `SHA256SUMS`.
4. Edit the notes on GitHub and publish the draft.

A tag with a suffix, such as `v0.1.0-rc1`, is marked as a pre-release. To build
the same files locally, run `packaging/release/build.sh v0.1.0`; they go to
`dist/`.
