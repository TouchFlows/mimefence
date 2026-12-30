package config

import (
	"testing"

	"github.com/TouchFlows/mimefence/internal/message"
)

func TestDocumentConfigDefaultsMatchEmailLimits(t *testing.T) {
	doc := Default().Document
	want := DocumentConfig{
		MaxFileBytes:      message.MaxPDFPartBytes,
		MaxDepth:          message.MaxArchiveDepth,
		MaxEntries:        message.MaxArchiveEntries,
		MaxEntryBytes:     message.MaxArchiveEntryBytes,
		MaxTotalBytes:     message.MaxArchiveTotalBytes,
		MaxTextBytes:      message.MaxArchiveTotalBytes,
		MaxXMLPartBytes:   message.MaxArchiveEntryBytes,
		MaxPDFStreams:     message.MaxPDFStreams,
		MaxPDFStreamBytes: message.MaxPDFStreamBytes,
		MaxPDFTotalBytes:  message.MaxPDFTotalBytes,
		ScanTimeout:       "30s",
	}
	if doc != want {
		t.Fatalf("document defaults = %+v, want %+v", doc, want)
	}
}

func TestDocumentConfigParseOverridesAndZerosUseDefaults(t *testing.T) {
	cfg, err := Parse([]byte(`{"document":{
		"max_file_bytes": 100,
		"max_depth": 3,
		"max_entries": 5,
		"max_entry_bytes": 50,
		"max_total_bytes": 400,
		"max_text_bytes": 300,
		"max_xml_part_bytes": 200,
		"max_pdf_streams": 7,
		"max_pdf_stream_bytes": 80,
		"max_pdf_total_bytes": 900,
		"scan_timeout": "2s"
	}}`))
	if err != nil {
		t.Fatal(err)
	}
	doc := cfg.Document
	if doc.MaxFileBytes != 100 || doc.MaxDepth != 3 || doc.MaxEntries != 5 || doc.MaxEntryBytes != 50 ||
		doc.MaxTotalBytes != 400 || doc.MaxTextBytes != 300 || doc.MaxXMLPartBytes != 200 ||
		doc.MaxPDFStreams != 7 || doc.MaxPDFStreamBytes != 80 || doc.MaxPDFTotalBytes != 900 || doc.ScanTimeout != "2s" {
		t.Fatalf("document config = %+v", doc)
	}

	zero, err := Parse([]byte(`{"document":{"max_file_bytes":0,"max_depth":0,"max_entries":0,"max_entry_bytes":0,"max_total_bytes":0,"max_text_bytes":0,"max_xml_part_bytes":0,"max_pdf_streams":0,"max_pdf_stream_bytes":0,"max_pdf_total_bytes":0}}`))
	if err != nil {
		t.Fatal(err)
	}
	if zero.Document != Default().Document {
		t.Fatalf("zero limits = %+v, want defaults %+v", zero.Document, Default().Document)
	}
}

func TestDocumentConfigRejectsInvalidValues(t *testing.T) {
	for _, field := range []string{
		"max_file_bytes", "max_depth", "max_entries", "max_entry_bytes", "max_total_bytes",
		"max_text_bytes", "max_xml_part_bytes", "max_pdf_streams", "max_pdf_stream_bytes", "max_pdf_total_bytes",
	} {
		if _, err := Parse([]byte(`{"document":{"` + field + `":-1}}`)); err == nil {
			t.Fatalf("Parse negative %s accepted", field)
		}
	}
	for _, raw := range []string{
		`{"document":{"scan_timeout":"soon"}}`,
		`{"document":{"scan_timeout":"0s"}}`,
		`{"document":{"scan_timeout":"-1s"}}`,
		`{"document":{"max_pdf_min_font_size":2}}`,
		`{"document":{"unknown":1}}`,
	} {
		if _, err := Parse([]byte(raw)); err == nil {
			t.Fatalf("Parse(%s) accepted invalid document config", raw)
		}
	}
}

func TestMilterDeepDocumentsDefaultOffAndParse(t *testing.T) {
	if Default().Milter.DeepDocuments {
		t.Fatal("milter deep_documents default must be false")
	}
	cfg, err := Parse([]byte(`{"milter":{"deep_documents":true}}`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Milter.DeepDocuments {
		t.Fatal("milter deep_documents override not applied")
	}
}
