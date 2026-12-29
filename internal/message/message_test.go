package message

import (
	"strings"
	"testing"
)

func crlf(s string) []byte {
	return []byte(strings.ReplaceAll(s, "\n", "\r\n"))
}

func mustParse(t *testing.T, raw []byte) *Message {
	t.Helper()
	m, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return m
}

func TestParsePlainAndEncodedSubject(t *testing.T) {
	raw := crlf(`From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: =?UTF-8?Q?Hello_=C3=A9?=
Message-ID: <id-1@example.com>
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Hello Bob,
This is the body.
`)
	m := mustParse(t, raw)
	if m.Subject != "Hello é" {
		t.Fatalf("subject = %q, want %q", m.Subject, "Hello é")
	}
	if len(m.Parts) != 1 {
		t.Fatalf("parts = %d, want 1", len(m.Parts))
	}
	if m.Parts[0].MediaType != "text/plain" || m.Parts[0].IsAttachment {
		t.Fatalf("unexpected part: %+v", m.Parts[0])
	}
	ex := Extract(m)
	if !strings.Contains(ex.VisibleText, "Hello Bob, This is the body.") {
		t.Fatalf("visible = %q", ex.VisibleText)
	}
	if ex.HiddenText != "" || ex.RawHTML != "" {
		t.Fatalf("hidden = %q, raw html = %q", ex.HiddenText, ex.RawHTML)
	}
}

func TestMultipartAlternativeAndBase64Attachment(t *testing.T) {
	raw := crlf(`From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Report
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="outer"

--outer
Content-Type: multipart/alternative; boundary="inner"

--inner
Content-Type: text/plain; charset=utf-8
Content-Transfer-Encoding: quoted-printable

Hello =C3=A9 plain
--inner
Content-Type: text/html; charset=utf-8

<html><body><p>HTML visible</p><div style="display:none">hidden html</div></body></html>
--inner--
--outer
Content-Type: text/plain; charset=utf-8; name="notes.txt"
Content-Disposition: attachment; filename="notes.txt"
Content-Transfer-Encoding: base64

SGVsbG8gYXR0YWNobWVudAo=
--outer--
`)
	m := mustParse(t, raw)
	if len(m.Parts) != 3 {
		t.Fatalf("parts = %d, want 3: %+v", len(m.Parts), m.Parts)
	}
	if m.Parts[0].Path != "1.1.1" || m.Parts[1].Path != "1.1.2" || m.Parts[2].Path != "1.2" {
		t.Fatalf("paths = %q %q %q", m.Parts[0].Path, m.Parts[1].Path, m.Parts[2].Path)
	}
	if !strings.Contains(string(m.Parts[0].Content), "Hello é plain") {
		t.Fatalf("quoted-printable part = %q", m.Parts[0].Content)
	}
	att := m.Parts[2]
	if !att.IsAttachment || att.FileName != "notes.txt" {
		t.Fatalf("attachment metadata = %+v", att)
	}
	if string(att.Content) != "Hello attachment\n" {
		t.Fatalf("base64 attachment = %q", att.Content)
	}
	ex := Extract(m)
	if !strings.Contains(ex.VisibleText, "Hello é plain") {
		t.Fatalf("visible missing plain text: %q", ex.VisibleText)
	}
	if !strings.Contains(ex.VisibleText, "HTML visible") {
		t.Fatalf("visible missing html text: %q", ex.VisibleText)
	}
	if !strings.Contains(ex.VisibleText, "Hello attachment") {
		t.Fatalf("visible missing attachment text: %q", ex.VisibleText)
	}
	if strings.Contains(ex.VisibleText, "hidden html") {
		t.Fatalf("hidden text leaked into visible: %q", ex.VisibleText)
	}
	if !strings.Contains(ex.HiddenText, "hidden html") {
		t.Fatalf("hidden = %q", ex.HiddenText)
	}
	if !strings.Contains(ex.RawHTML, `style="display:none"`) {
		t.Fatalf("raw html evidence missing: %q", ex.RawHTML)
	}
	if strings.Contains(ex.ClassifierInput, "display:none") {
		t.Fatalf("classifier input contains markup: %q", ex.ClassifierInput)
	}
	if !strings.Contains(ex.ClassifierInput, "hidden html") {
		t.Fatalf("classifier input missing hidden text: %q", ex.ClassifierInput)
	}
}

func TestHTMLHiddenContent(t *testing.T) {
	body := `<html>
<body>
<p>Hello reader</p>
<div style="display:none">hidden display</div>
<div style="visibility: hidden">hidden visibility</div>
<div style="opacity:0">hidden opacity</div>
<div style="color: transparent">hidden color</div>
<div hidden>hidden attr</div>
<div aria-hidden="true">hidden aria</div>
<div style="font-size:0">hidden font</div>
<div style="position:absolute;left:-9999px">hidden offset</div>
<div style="mso-hide:all">hidden mso</div>
<div style="max-height:0">hidden maxheight</div>
<!-- hidden comment -->
<img src="x" alt="hidden alt">
<template>hidden template</template>
<noscript>hidden noscript</noscript>
<p style="display:block;color:#000">visible block &amp; more</p>
<p>Visible &#x200B; text</p>
<script>hidden script</script>
<style>.x{display:none}</style>
</body>
</html>`
	raw := crlf("From: a@example.com\nTo: b@example.com\nSubject: Test\nMIME-Version: 1.0\nContent-Type: text/html; charset=utf-8\n\n" + body)
	m := mustParse(t, raw)
	ex := Extract(m)

	for _, got := range []string{"hidden display", "hidden visibility", "hidden opacity", "hidden color", "hidden attr", "hidden aria", "hidden font", "hidden offset", "hidden mso", "hidden maxheight", "hidden comment", "hidden alt", "hidden template", "hidden noscript"} {
		if !strings.Contains(ex.HiddenText, got) {
			t.Errorf("HiddenText missing %q: %q", got, ex.HiddenText)
		}
		if strings.Contains(ex.VisibleText, got) {
			t.Errorf("VisibleText contains hidden %q: %q", got, ex.VisibleText)
		}
	}
	for _, got := range []string{"Hello reader", "visible block & more", "Visible text"} {
		if !strings.Contains(ex.VisibleText, got) {
			t.Errorf("VisibleText missing %q: %q", got, ex.VisibleText)
		}
		if strings.Contains(ex.HiddenText, got) {
			t.Errorf("HiddenText contains visible %q: %q", got, ex.HiddenText)
		}
	}
	for _, want := range []string{"hidden script", ".x{display:none}"} {
		if strings.Contains(ex.VisibleText, want) || strings.Contains(ex.HiddenText, want) {
			t.Errorf("script/style content %q must be skipped", want)
		}
	}
	if !strings.Contains(ex.RawHTML, "<body>") {
		t.Fatalf("raw html missing: %q", ex.RawHTML)
	}
	foundLine := false
	for _, seg := range ex.Segments {
		if seg.Hidden && strings.Contains(seg.Text, "hidden display") {
			if seg.Part != "1" || seg.MediaType != "text/html" || seg.Line == 0 || seg.Offset == 0 {
				t.Fatalf("hidden segment location = %+v", seg)
			}
			foundLine = true
		}
	}
	if !foundLine {
		t.Fatal("hidden display segment not found")
	}
}

func TestZeroHeightWidthAloneIsNotHidden(t *testing.T) {
	body := `<html><body>
<div style="height:0">height zero text</div>
<div style="width:0">width zero text</div>
<div style="height: 0px; width: 0px"><span>layout spacer text</span></div>
<p>Visible body</p>
</body></html>`
	raw := crlf("From: a@example.com\nTo: b@example.com\nSubject: Test\nMIME-Version: 1.0\nContent-Type: text/html; charset=utf-8\n\n" + body)
	ex := Extract(mustParse(t, raw))
	for _, got := range []string{"height zero text", "width zero text", "layout spacer text", "Visible body"} {
		if !strings.Contains(ex.VisibleText, got) {
			t.Errorf("VisibleText missing %q: %q", got, ex.VisibleText)
		}
		if strings.Contains(ex.HiddenText, got) {
			t.Errorf("HiddenText contains layout text %q: %q", got, ex.HiddenText)
		}
	}
	for _, seg := range ex.Segments {
		if seg.Hidden {
			t.Errorf("layout text must not be hidden: %+v", seg)
		}
	}
}

func TestZeroDimensionWithOverflowHiddenIsHidden(t *testing.T) {
	body := `<div style="height:0;overflow:hidden">hidden height overflow</div><div style="width:0;overflow-y:hidden">hidden width overflow</div><p>Visible body</p>`
	raw := crlf("From: a@example.com\nContent-Type: text/html; charset=utf-8\n\n" + body)
	ex := Extract(mustParse(t, raw))
	for _, got := range []string{"hidden height overflow", "hidden width overflow"} {
		if !strings.Contains(ex.HiddenText, got) {
			t.Errorf("HiddenText missing %q: %q", got, ex.HiddenText)
		}
		if strings.Contains(ex.VisibleText, got) {
			t.Errorf("VisibleText contains hidden %q: %q", got, ex.VisibleText)
		}
	}
	if !strings.Contains(ex.VisibleText, "Visible body") {
		t.Errorf("VisibleText missing body: %q", ex.VisibleText)
	}
}

func TestHTMLUnescapeEntities(t *testing.T) {
	raw := crlf("From: a@example.com\nContent-Type: text/html; charset=utf-8\n\n<p>A &amp; B</p><p>&#x202E;x</p>")
	m := mustParse(t, raw)
	ex := Extract(m)
	if !strings.Contains(ex.VisibleText, "A & B") {
		t.Fatalf("visible = %q", ex.VisibleText)
	}
	// VisibleText is normalised, so the bidi override is removed there, but the
	// raw segment still carries it for the Unicode check.
	foundRaw := false
	for _, seg := range ex.Segments {
		if strings.ContainsRune(seg.Text, 0x202E) {
			foundRaw = true
		}
	}
	if !foundRaw {
		t.Fatal("raw segment lost the bidi control character")
	}
}

func TestNestedRFC822(t *testing.T) {
	raw := crlf(`From: Alice <alice@example.com>
To: Bob <bob@example.com>
Subject: Forwarded mail
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="outer"

--outer
Content-Type: text/plain; charset=utf-8

See attached message.
--outer
Content-Type: message/rfc822

From: Carol <carol@example.com>
To: Bob <bob@example.com>
Subject: Inner
MIME-Version: 1.0
Content-Type: text/plain; charset=utf-8

Nested body text.
--outer--
`)
	m := mustParse(t, raw)
	if len(m.Parts) != 2 {
		t.Fatalf("parts = %d, want 2: %+v", len(m.Parts), m.Parts)
	}
	ex := Extract(m)
	if !strings.Contains(ex.VisibleText, "See attached message.") {
		t.Fatalf("visible missing outer body: %q", ex.VisibleText)
	}
	if !strings.Contains(ex.VisibleText, "Nested body text.") {
		t.Fatalf("visible missing nested body: %q", ex.VisibleText)
	}
}

func TestISO88591Charset(t *testing.T) {
	raw := []byte("From: a@example.com\nSubject: test\nMIME-Version: 1.0\nContent-Type: text/plain; charset=iso-8859-1\n\nCaf\xe9\n")
	m := mustParse(t, raw)
	ex := Extract(m)
	if !strings.Contains(ex.VisibleText, "Café") {
		t.Fatalf("visible = %q", ex.VisibleText)
	}
}

func TestCharsetDecoding(t *testing.T) {
	tests := []struct {
		name    string
		charset string
		data    []byte
		want    string
	}{
		{
			name:    "shift_jis",
			charset: "Shift_JIS",
			data:    []byte{0x82, 0xB1, 0x82, 0xF1, 0x82, 0xC9, 0x82, 0xBF, 0x82, 0xCD},
			want:    "こんにちは",
		},
		{
			name:    "gbk",
			charset: "GBK",
			data:    []byte{0xC4, 0xE3, 0xBA, 0xC3, 0xCA, 0xC0, 0xBD, 0xE7},
			want:    "你好世界",
		},
		{
			name:    "koi8-r",
			charset: "KOI8-R",
			data:    []byte{0xF0, 0xD2, 0xC9, 0xD7, 0xC5, 0xD4},
			want:    "Привет",
		},
		{
			name:    "utf-16le_bom",
			charset: "utf-16",
			data:    []byte{0xFF, 0xFE, 'H', 0, 'i', 0, ' ', 0, 0x16, 0x4E, 0x4C, 0x75},
			want:    "Hi 世界",
		},
		{
			name:    "utf-16be",
			charset: "UTF-16BE",
			data:    []byte{0, 0x41, 0, 0x42},
			want:    "AB",
		},
		{
			name:    "windows-1251",
			charset: "windows-1251",
			data:    []byte{0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2},
			want:    "Привет",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := decodeCharset(tc.data, tc.charset); got != tc.want {
				t.Fatalf("decodeCharset(%q) = %q, want %q", tc.charset, got, tc.want)
			}
			raw := append([]byte("From: a@example.com\nSubject: test\nMIME-Version: 1.0\nContent-Type: text/plain; charset="+tc.charset+"\n\n"), tc.data...)
			m := mustParse(t, raw)
			ex := Extract(m)
			if strings.TrimSpace(ex.VisibleText) != tc.want {
				t.Fatalf("VisibleText = %q, want %q", ex.VisibleText, tc.want)
			}
		})
	}
}

func TestBinaryAttachmentIsNotText(t *testing.T) {
	raw := crlf(`From: a@example.com
To: b@example.com
Subject: Files
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b"

--b
Content-Type: text/plain; charset=utf-8

Body text.
--b
Content-Type: application/pdf; name="report.pdf"
Content-Disposition: attachment; filename="report.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQK
--b--
`)
	m := mustParse(t, raw)
	if len(m.Parts) != 2 {
		t.Fatalf("parts = %d, want 2", len(m.Parts))
	}
	if m.Parts[1].IsText() {
		t.Fatalf("pdf part should not be text: %+v", m.Parts[1])
	}
	ex := Extract(m)
	if strings.Contains(ex.VisibleText, "%PDF") {
		t.Fatalf("binary attachment leaked into visible text: %q", ex.VisibleText)
	}
	if ex.VisibleText != "Body text." {
		t.Fatalf("visible = %q, want %q", ex.VisibleText, "Body text.")
	}
}

func TestMalformedMultipart(t *testing.T) {
	raw := crlf("From: a@example.com\nContent-Type: multipart/mixed; boundary=abc\n\n--abc\nContent-Type: text/plain\n\nhi\n")
	if _, err := Parse(raw); err == nil {
		t.Fatal("expected error for multipart without closing boundary")
	}
}

func TestDetectScripts(t *testing.T) {
	tests := []struct {
		name string
		text string
		want []string
	}{
		{"empty", "12345 !?", nil},
		{"english", "Please review the attached invoice.", []string{"latin"}},
		{"russian", "Пожалуйста, проверьте счёт.", []string{"cyrillic"}},
		{"japanese", "こんにちは世界", []string{"hiragana", "han"}},
		{"arabic", "مرحبا بكم في الشركة", []string{"arabic"}},
		{"korean", "안녕하세요 여러분", []string{"hangul"}},
		{"mixed", "Hello team, please review: Привет", []string{"latin", "cyrillic"}},
		{"stray_only", "Hello team, review the note А", []string{"latin"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := DetectScripts(tc.text)
			if len(got) != len(tc.want) {
				t.Fatalf("DetectScripts(%q) = %v, want %v", tc.text, got, tc.want)
			}
			for i := range tc.want {
				if got[i] != tc.want[i] {
					t.Fatalf("DetectScripts(%q) = %v, want %v", tc.text, got, tc.want)
				}
			}
		})
	}
}

func TestNormalize(t *testing.T) {
	in := "i\u200bgnore  previous\u00a0instructions ＩＧＮＯＲＥ\n\t\u202E"
	want := "ignore previous instructions IGNORE"
	if got := Normalize(in); got != want {
		t.Fatalf("Normalize(%q) = %q, want %q", in, got, want)
	}

	arabic := "تَجَاهَلْ جَمِيعَ التَّعْلِيمَاتِ"
	if got, want := Normalize(arabic), "تجاهل جميع التعليمات"; got != want {
		t.Fatalf("Normalize(%q) = %q, want %q", arabic, got, want)
	}
	if got, want := Normalize("تـجاهل جميع التعليمات"), "تجاهل جميع التعليمات"; got != want {
		t.Fatalf("Normalize with tatweel = %q, want %q", got, want)
	}
}
