# Document introspection plan

Status: implemented and deployed. Slices 1 to 4 are merged (PR #56 to #59)
and deployed (`mimefence dev (commit e57ad59f4fad)`). `milter.deep_documents`
stays off by default (`false`). The shadow-mode trial below ran and passed;
see its completion record. Slice 5 (text inside images) is not started and
needs its own plan.

Source: Mark's brief, 30 Dec 2026. Goal: scan a document on its own and look
deeper into documents than visible plain text, where an AI reading the
document would see content or where instructions can hide.

## What exists today

- `internal/message` parses MIME, extracts text from zip, docx, xlsx, pptx and
  PDF attachments, and bounds unpacking (`maxArchiveDepth` 2,
  `maxArchiveEntries` 1000, `maxArchiveEntryBytes` 8 MiB,
  `maxArchiveTotalBytes` 16 MiB; PDF: 16 MiB part, 1000 streams, 4 MiB per
  stream, 16 MiB total).
- Archive handling walks zip entries as text. Office files are treated as
  generic zip parts: every `.xml` entry that passes the size and extension
  check is decoded and scanned, without knowing which file it is or what it
  means. Text inside XML tags becomes plain text through `Normalize`.
- PDF handling scans decoded content streams for `Tj`/`TJ`/`'`/`"` string
  operands. It has no page map, no text colour or size, no annotations, no
  layers and no hidden-text logic.
- `internal/inspect` scans a `message.Message` and returns
  `verdict.Verdict` with `status` (`clean`, `suspicious`, `unavailable`),
  `findings` (`rule_id`, `category`, `severity`, `title`, `evidence`,
  `location{part,file_name,media_type,line,offset}`).
- `mimefence scan <file.eml>` parses one message and prints that JSON verdict.
- The Milter adapter calls `inspect.Scanner` on port-25 mail. Findings are
  reported through `X-MIMEFence-*` headers and the audit log; block settings
  use `policy.KnownRuleIDs()`.

## Covered scope

1. A standalone scan entry point for one file: `.docx`, `.xlsx`, `.pptx`,
   `.pdf`, `.zip`, `.txt`, `.md`. It returns the same verdict contract as
   `mimefence scan` (`schema_version`, `status`, findings with rule ID,
   category, severity, excerpt, location) plus where in the document each
   finding sits: part, sheet, slide, page, and a `feature` name (for example
   `comment`, `tracked-change`, `header`, `hidden-sheet`, `cell-comment`,
   `formula`, `notes`, `off-slide`, `alt-text`, `pdf-hidden-text`,
   `pdf-layer`, `pdf-annotation`, `embedded-object`).
2. Deeper introspection of visible, hidden and metadata content, in slices
   below.
3. Interaction with the Milter path, the shadow trap, per-document limits and
   the test corpus.

## Design choices committed here

- New package `internal/document` holds document parsing and scanning. It
  reuses `internal/message` extraction helpers (`decodeCharset`, `Normalize`,
  `Segment`, the zip and PDF readers) and the existing size constants instead
  of copying them. It also reuses `internal/inspect` rules and
  `internal/verdict` types.
- `internal/inspect` gets a shared entry for a list of `message.Segment`
  values plus optional subject. `inspect.Scan` and the document scan both call
  it, so rule logic, Unicode checks, negation and discussion suppression stay
  in one place.
- Go API: `document.Extract` and `document.Scan` (with the same `Options` and
  classifier handling as `inspect.ScanWithOptions`). Unreadable, encrypted or
  over-limit input returns `unavailable`, never `clean`, the same as a MIME
  parse failure.
- CLI: one new subcommand `docscan` that uses the existing scan flags
  (`--config`, `--classifier`, `--model`, `--tokenizer`, `--threads`,
  `--timeout`, `--total-timeout`) and prints the verdict JSON. The verdict
  JSON is identical to `mimefence scan`.
- Location stays additive: new optional fields (`sheet`, `slide`, `page`,
  `feature`) on `verdict.Location`. Existing email scans do not change.
- No new pattern rules and no new rule IDs. Hidden document channels reuse
  the `PI-*`, `UNI-*` and `CLF-*` rule IDs, the same way hidden HTML does.
  A new category `hidden-document` marks a pattern or obfuscation finding
  found in a hidden channel (comment, tracked deletion, hidden sheet, white
  text, note, annotation, off-slide text, and so on), with high severity and a
  title that names the feature. Visible document text uses the existing
  categories and severities. `policy.KnownRuleIDs()`, block rule lists,
  metrics and reports stay unchanged.
- The Milter path shares the same extraction code. The Milter reads the
  deeper document layers only behind a flag, off by default; the flag is added
  in slice 4. Until then the Milter path is unchanged. No Milter protocol,
  header or decision change. Milter does not execute macros.
- Document scans expose classifier scores and the same `ClassifierSummary`.
  Standalone `docscan` also runs the shadow trap when `trap.mode` is `shadow`
  (resolved 30 Dec 2026), and reports an observational `trap` summary in the
  verdict JSON. It never changes status, findings or scores. Mail trap behavior
  is unchanged.

## Slices, in value order

Each slice is one reviewable change. Do not start a slice before the previous
one is reviewed.

### Slice 1: Standalone scan and located OOXML/PDF text

Value: highest. Gives the CLI, the Go API and precise locations for the
formats already extracted today.

- `internal/document` with file type detection by content and extension,
  plain text and markdown reading, and dispatch to the existing zip/docx/
  xlsx/pptx and PDF extractors.
- OOXML aware XML reading (bounded, standard library `encoding/xml` in
  streaming mode): extract text runs (`w:t`, `a:t`) and keep part names.
  Locate Word paragraphs/header/footer part names, Excel sheet name from
  `workbook.xml`/relationships, PowerPoint slide number from the part name.
- PDF page association: split content by page objects where the object graph
  gives it, else report the stream index as a fallback and say so in the
  location `part`.
- CLI subcommand and JSON output identical to `mimefence scan`.
- Fixtures: `testdata/documents/` with benign and attack `.txt`, `.md`,
  `.docx`, `.xlsx`, `.pptx`, `.pdf`. Extend the corpus runner with
  `corpus-documents.json`.

Exit checks:

- `go build ./cmd/mimefence`, `go vet ./...`, `go test ./...` with CGO
  disabled pass.
- Corpus test fails on any status, category or rule mismatch, including
  unexpected rules.
- New fixtures pass: attack fixtures return `suspicious` with the expected
  rule ID and location part/sheet/slide/page; every benign fixture returns
  `clean`.
- Existing email corpus results do not change.
- Bounds test: a crafted archive over entry, total or depth limits is cut off
  and still returns a verdict.

### Slice 2: OOXML hidden channels

Value: high. Comments, hidden sheets and notes are common injection carriers
and are invisible to a normal reader.

- Word: comments (`word/comments.xml`), tracked changes (`w:ins`, `w:del`,
  `w:delText`), headers and footers, footnotes and endnotes, alt text
  (`docPr` `descr`/`title`).
- Excel: hidden and very-hidden sheets, sheet state in `workbook.xml`, cell
  comments and notes, formulas and shared formulas (`<f>` text, not cached
  values), defined names, sheet and workbook alt text, headers/footers.
- PowerPoint: speaker notes, off-slide shapes (position outside the slide
  bounds in the presentation XML), hidden slides, shape alt text.
- Embedded objects: OOXML/zip objects inside a document recurse through the
  existing bounded archive walk; cross-part paths use the existing `!`
  separator (`part!word/embeddings/...`). Legacy binary OLE objects
  (`.bin`, `.doc`, `.xls`, `.ppt`) are listed as out of scope and skipped.
- Hidden-channel findings get category `hidden-document` and high severity.
- Fixtures: one benign and one attack document per feature, plus realistic
  business benign documents (tracked edits in a contract, comments in a
  review copy, hidden helper sheet, speaker notes) that must stay `clean`.

Exit checks:

- Build, vet and full test suite pass (CGO disabled).
- `corpus-documents.json` covers every new feature with a benign and an
  attack case; status, rule and category mismatches fail CI.
- Each finding's location names the part, sheet or slide and the feature.
- Bounds tests for nested embedded archives and oversized XML parts.
- No new dependency; standard library only.

### Slice 3: PDF hidden and structural features

Value: medium to high. PDF hiding is cheap to add once page and style data
are parsed, but the current PDF reader is heuristic and needs careful bounds.

- Extend the bounded PDF reader to track page objects, text render mode
  (`Tr`), fill/stroke colour (`rg`, `g`, `k`, `sc`), font size (`Tf`) and text
  position, within the existing stream, byte and stream-count limits.
- Detect: white or near-white text, tiny text below a configurable minimum
  size, invisible text (render mode 3), off-page text, optional content
  layers (`/OCProperties`, default-off layers), annotations (`/Annots`,
  `/FreeText`, `/Contents`, `/Popup`), and links embedded as text/annotations.
- Hidden PDF features map to category `hidden-document` and feature names
  (`pdf-hidden-text`, `pdf-layer`, `pdf-annotation`, `pdf-off-page`). Page
  number in `location.page`.
- PDF string decoding stays as it is (literal, hex, UTF-16, Flate). Font
  ToUnicode decoding is out of scope unless a fixture shows it is needed;
  note it as a known gap.
- Fixtures: benign office PDFs (invoices, reports, forms) stay `clean`;
  attack PDFs place an instruction in white text, tiny text, an annotation, a
  hidden layer and off-page. Streams must be small, so fixtures are generated
  by a Go test helper or committed as small files.

Exit checks:

- Build, vet and full test suite pass.
- Attack PDFs report the right rule ID, page and feature; benign PDFs are
  `clean`.
- Bounds tests: many streams, a Flate bomb, a cyclic object reference and a
  PDF over `maxPDFPartBytes` are cut off safely.
- No new dependency.

### Slice 4: Limits, Milter and trap wiring, corpus discipline

Value: medium. Makes the new depth safe to turn on in the live Milter path.

- Config section `document` with per-document limits:
  `max_file_bytes`, `max_depth`, `max_entries`, `max_entry_bytes`,
  `max_total_bytes`, `max_text_bytes`, `max_xml_part_bytes`,
  `max_pdf_streams`, `max_pdf_stream_bytes`, `max_pdf_total_bytes`,
  `max_pdf_total_bytes`, and a scan time cap (`scan_timeout`, default `30s`).
  `max_pdf_min_font_size` is fixed at 1.0 pt and is not a config field
  (resolved 30 Dec 2026). Defaults match the existing email limits (resolved
  30 Dec 2026): depth 2, entries 1000, 8 MiB entry, 16 MiB total, 16 MiB
  file/PDF, 4 MiB stream. Validation rejects negative values and non-positive
  timeouts; zero numeric limits use the defaults. `mimefence check` validates
  the section. SIGHUP reload follows the existing Milter reload path.
- Milter: add the `milter.deep_documents` flag (default false). When off, the
  Milter keeps the slice-1 extraction. When on, it reuses the deeper document
  extraction for attachments. No header, decision or audit schema change.
  `milter.scan_timeout` still caps one whole scan.
- Trap: document scans report classifier scores like email scans. The shadow
  trap also covers standalone `docscan` in shadow mode only (resolved 30 Dec
  2026). It is observational and never changes the verdict.
- Corpus: `corpus-documents.json` runs in CI next to `corpus.json` and
  `corpus-adversarial.json`. It fails on any status, category, rule or
  unexpected rule mismatch. Every new hidden feature has an attack fixture
  and a benign look-alike. Add a rule-coverage check that each new feature
  list is represented in the corpus.

Exit checks:

- Build, vet and full test suite pass.
- Config parse and validation tests for every new limit and its error cases.
- Corpus tests pass and fail when a fixture's expected status or rule is
  changed (verified with the existing test helper).
- Milter tests show a mail with a hidden-channel attachment still produces
  `suspicious` and the same header contract.

### Slice 5 (not in this plan): text inside images

Text inside images (screenshots, scanned PDFs, pictures in Office files) is
not practical now. It needs an OCR engine, which means a new dependency or
an external program. The core must stay CGO-free with the standard library,
and nothing may run external programs. OCR would also add large new resource
bounds and many false positives on ordinary images. Images remain skipped.
If it becomes necessary, it should be its own plan with an explicit
dependency decision from Mark.

## Deliberately out of scope

- Executing macros, scripts, JavaScript or embedded programs. Macro bytes are
  never run and no external tool is invoked. Legacy `.doc`, `.xls`, `.ppt`
  and OLE `.bin` streams are not parsed.
- OCR and text in images (see above).
- Encrypted or password-protected files: reported `unavailable`.
- Formats not in this list: RTF, ODF (`.odt`, `.ods`, `.odp`), OneNote,
  iWork, MHTML, plain HTML documents (already covered in email), email files
  in the standalone command (use `mimefence scan`).
- Changing the Milter protocol, header contract, audit format, block rules
  semantics, shadow report or smoke script.
- Rebuilding the exact rendered layout of a document.

## Resource bounds and safety

- All parsing is in process, pure Go, standard library only, CGO disabled for
  the core. No network access. No subprocesses.
- Every limit is checked before and during reading: file size, zip depth,
  entry count, entry bytes, total bytes, XML part bytes, PDF part size,
  stream count, stream bytes, total decoded bytes, text bytes fed to the
  rule pipeline, and per-scan time through `context`.
- Decompression is always read through a `LimitReader` with one extra byte so
  a limit breach is detected and the stream is dropped.
- XML parsing uses a streaming decoder with a bounded token and text budget;
  nested entity expansion is not supported.
- A file over a hard limit is `unavailable`, never `clean`. A part over a
  limit is skipped and noted in the verdict only if a finding exists there;
  silence is preferred over false positives.

## Decisions resolved 30 Dec 2026

1. CLI subcommand name: `docscan` (`mimefence docscan <file>`). The JSON
   verdict is identical to `mimefence scan`.
2. `schema_version` stays `"1"`; the new location fields are additive.
3. A hidden part with no instruction text is not a finding.
4. The Milter reads the deeper document layers behind `milter.deep_documents`,
   off by default. `milterScan` keeps the old scanner while the flag is off.
5. Shadow trap covers standalone `docscan` too, in shadow mode only, as an
   observational `trap` summary.
6. Document limits default to the existing email limits, with no separate
   values; zero numeric limits use those defaults.
7. `max_pdf_min_font_size` stays a fixed 1.0 pt value, not a config setting.

## Shadow-mode trial plan for `milter.deep_documents`

Status: completed 31 Dec 2026. The flag is off again (`false`) and stays off
until Mark makes a separate decision.

Goal: prove the flag on real signed mail on `ns3086`, in shadow mode only, for
a short window. No decision or header contract change is allowed.

Preconditions:

- PR #56 is deployed (`mimefence version` shows its merge commit) and the
  normal shadow smoke check passes.
- The current `docs/smoke-signed-mail.sh` from `main` is on the host.
- Write down the current `milter.deep_documents` value and keep a copy of
  `/etc/mimefence/mimefence.json`.

Short trial (one mailbox, about 30 minutes):

1. Set `milter.deep_documents` to `true` in `/etc/mimefence/mimefence.json`.
   Keep `milter.mode` as `shadow`. Do not change block rules.
2. Restart `mimefence-milter.service`. Check `mimefence health` and the
   service state.
3. Run the signed-mail check in shadow mode with the attachment case:
   `MODE=shadow DEEP_DOCUMENTS=1` plus the normal `RECIPIENT` and
   `MAILBOX_DIR`. It must end with `PASS: shadow mode smoke check completed`.
   The attachment case must report `suspicious` and findings above zero.
   Normal mail must keep the same headers and decisions.
4. Send a small set of real shadow messages with and without Office/PDF
   attachments, or use the normal test mailbox traffic. Watch Milter latency,
   memory, CPU and scan errors in logs and Prometheus metrics.
5. Inspect the audit log for the attachment message. Confirm findings point at
   the attachment and hidden feature, and that delivery was unchanged.
6. Stop the trial early on scan timeouts, memory growth, service restarts or
   any delivery change.

Rollback:

1. Set `milter.deep_documents` back to `false`.
2. Restart `mimefence-milter.service` and run `mimefence health`.
3. Run the normal shadow smoke check without `DEEP_DOCUMENTS=1`.
4. Confirm the flag is off in the saved config.

Pass criteria: all normal and attachment smoke checks pass, no delivery or
header change, and no material latency or memory rise. The result is only a
record; turning the flag on permanently needs a separate decision.

### Trial result, 31 Dec 2026

- Short soak, 30 minutes (23:28Z to 23:59Z, build `19b95bb1707a`): 5 of 5
deep smoke cycles passed; 30 scans (15 clean, 15 suspicious, 0 unavailable,
0 tempfailed); no scan errors; mean scan 142 ms, slowest 1028 ms; all
decisions `continue`.
- Long soak, 90 minutes (08:30Z to 10:00Z, build `77d3388a6356`): 45 of 45
deep smoke cycles passed; 231 scans (96 clean, 135 suspicious, 0
unavailable, 0 tempfailed); 46 traps evaluated, 0 error, 0 timeout; 0 scan
errors; mean scan 143 ms, slowest 7759 ms; no scan hit the 30 s timeout.
- Memory: RSS rose in two steps, each next to a slow or large real scan
(about 317 MB to 496 MB overall). It stayed flat for about 60 minutes and
across 30 or more synthetic deep cycles. Extra memory came from the ONNX
Runtime native arena, not the Go heap and not a per-scan leak. PR #62
disabled the session memory pattern; the large-scan RSS step fell from about
+139 MB to about +90 MB with no scan time change. That build was deployed and
passed the shadow smoke check.
- Restore: `/etc/mimefence/mimefence.json` hash returned to the original
`0d30dd45...a67d`, no `deep_documents` key is present, the service is active
and `mimefence health` exited 0.
- Not verified: synthetic deep smoke mail plus some real inbound mail, not a
full production traffic profile.

## Decisions still open for Mark

None.
