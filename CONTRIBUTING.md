# Contributing to MIMEFence

Thank you for helping. You do not need to know Go: a new attack email that
MIMEFence misses is one of the most useful things you can send.

**Found a security flaw?** Do not open an issue. Follow [SECURITY.md](SECURITY.md).

## Ways to help

- **Missed attack:** an email that carries instructions for an AI assistant and
  is reported as `clean`.
- **False alarm:** a harmless email that is reported as `suspicious`.
- **Languages:** detection patterns exist for English, German, French, Spanish,
  Russian, Chinese, Japanese, Korean and Arabic. Native speakers can correct
  them or test them with natural wording.
- **Setup reports:** how MIMEFence behaves with your mail server.
- **Code and documentation.**

For a larger change, open an issue first so we can agree on the approach.

## Never send real mail

Samples become public and stay in the Git history. Use synthetic emails, or
remove every name, address, message ID, link and header that identifies someone.
Use `example.com` addresses. We delete samples that contain personal data.

## Add a test email

1. Save the message as an `.eml` file in `testdata/attacks/` or
   `testdata/benign/`.
2. See what MIMEFence reports:

   ```bash
   go build ./cmd/mimefence
   ./mimefence scan testdata/attacks/your-sample.eml
   ```

3. Add the result you expect to `testdata/corpus.json`. A harmless email needs
   only its file and status:

   ```json
   { "file": "benign/your-sample.eml", "status": "clean" }
   ```

   An attack also lists its categories and rules:

   ```json
   {
     "file": "attacks/your-sample.eml",
     "status": "suspicious",
     "categories": ["hidden-html"],
     "rules": ["PI-001"]
   }
   ```

4. Run `go test ./internal/inspect`.

If MIMEFence misses your attack, the test will fail until a rule is improved. If
you do not want to write the rule, open an issue with the sample instead.

## Build and test

The core needs Go 1.24 or later and no C compiler:

```bash
CGO_ENABLED=0 go build ./...
go vet ./...
go test ./... -count=1
```

CI also runs the race detector, which needs a C compiler:

```bash
CGO_ENABLED=1 go test -race ./... -count=1
```

If you change the Milter or the packaging, run the Postfix smoke test:

```bash
docker build -f packaging/docker/Dockerfile -t mimefence-smoke .
docker run --rm mimefence-smoke
```

The optional ONNX classifier needs ONNX Runtime 1.30.0 and the Fortress-XS model.
The exact steps are in [`.github/workflows/ci.yml`](.github/workflows/ci.yml).
Defects in the model itself belong with its
[upstream project](https://huggingface.co/gantrly/fortress-xs).

## Rules for changes

- Every change in behaviour comes with a test that covers it.
- Keep existing rule IDs, header names and configuration keys working. Operators
  build policies and reports on them.
- A new detection rule needs at least one attack it catches and one similar
  harmless email it leaves alone.
- A scanner failure must never be reported as `clean`, and must not stop mail
  delivery by default.
- Never rewrite message bodies, attachments or signed headers.
- Message content must stay on the operator's server. Do not add network calls or
  usage tracking.
- Format Go code with `gofmt`.

## Pull requests

Keep each pull request to one subject. Say what changes, why, and how you tested
it. You are responsible for the code you submit, including code written with AI
tools, so review and test it before you open the pull request.

MIMEFence is licensed under [Apache-2.0](LICENSE). Unless you say otherwise, your
contributions are submitted under the same licence.

MIMEFence is built and maintained by [TouchFlows](https://www.touchflows.com/en/custom-development/mimefence/).
