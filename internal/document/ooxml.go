package document

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/TouchFlows/mimefence/internal/message"
)

// readZipEntries reads zip entries with the configured document bounds.
func readZipEntries(data []byte, lim Limits) (map[string][]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("open zip: %w", err)
	}
	files := make(map[string][]byte)
	used := 0
	entries := 0
	for _, f := range zr.File {
		if entries >= lim.MaxEntries {
			break
		}
		entries++
		if f.FileInfo().IsDir() || f.Name == "" {
			continue
		}
		if f.UncompressedSize64 > uint64(lim.MaxEntryBytes) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		content, err := io.ReadAll(io.LimitReader(rc, int64(lim.MaxEntryBytes)+1))
		rc.Close()
		if err != nil || len(content) > lim.MaxEntryBytes {
			continue
		}
		if strings.HasSuffix(strings.ToLower(f.Name), ".xml") && len(content) > lim.MaxXMLPartBytes {
			continue
		}
		if used+len(content) > lim.MaxTotalBytes {
			break
		}
		used += len(content)
		files[f.Name] = content
	}
	return files, nil
}

// xmlRuns extracts text runs inside paragraphs, keeping run order. Word and
// PowerPoint split words across runs, so runs inside one paragraph are joined
// without a separator; each paragraph ends with a newline.
func xmlRuns(data []byte, runLocal, paragraphLocal string) string {
	if len(data) > message.MaxArchiveEntryBytes {
		return ""
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var b strings.Builder
	var run strings.Builder
	inRun := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == runLocal {
				inRun = true
				run.Reset()
			}
		case xml.CharData:
			if inRun {
				run.Write(t)
			}
		case xml.EndElement:
			if t.Name.Local == runLocal && inRun {
				b.WriteString(run.String())
				inRun = false
			} else if t.Name.Local == paragraphLocal {
				b.WriteByte('\n')
			}
		}
		if b.Len() > message.MaxArchiveEntryBytes {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func collectAltAttrs(attrs []xml.Attr, out *[]string) {
	for _, a := range attrs {
		if a.Name.Local != "descr" && a.Name.Local != "title" {
			continue
		}
		if s := strings.TrimSpace(a.Value); s != "" {
			*out = append(*out, s)
		}
	}
}

func collectAltText(data []byte) []string {
	if len(data) == 0 || len(data) > message.MaxArchiveEntryBytes {
		return nil
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var alt []string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		start, ok := tok.(xml.StartElement)
		if !ok {
			continue
		}
		if start.Name.Local == "docPr" || start.Name.Local == "cNvPr" {
			collectAltAttrs(start.Attr, &alt)
		}
		if len(alt) >= message.MaxArchiveEntries {
			break
		}
	}
	return alt
}

// corePropertiesText extracts title, subject, description and keywords from
// docProps/core.xml in document order.
func corePropertiesText(data []byte) string {
	if len(data) == 0 || len(data) > message.MaxArchiveEntryBytes {
		return ""
	}
	wanted := map[string]bool{
		"title": true, "subject": true, "description": true, "keywords": true,
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var parts []string
	var cur strings.Builder
	capture := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if wanted[t.Name.Local] {
				capture = true
				cur.Reset()
			}
		case xml.CharData:
			if capture {
				cur.Write(t)
			}
		case xml.EndElement:
			if capture && wanted[t.Name.Local] {
				if s := strings.TrimSpace(cur.String()); s != "" {
					parts = append(parts, s)
				}
				capture = false
			}
		}
	}
	return strings.Join(parts, "\n")
}

func appendCoreProperties(segs []message.Segment, files map[string][]byte, prefix string) []message.Segment {
	if text := corePropertiesText(files["docProps/core.xml"]); text != "" {
		segs = append(segs, message.Segment{
			Part:      prefix + "docProps/core.xml",
			FileName:  "core.xml",
			MediaType: "text/plain",
			Text:      text,
		})
	}
	return segs
}

type wordParts struct {
	visible string
	tracked string
	alt     []string
}

// parseWordDocument separates visible body text from tracked insertions and
// deletions, and collects drawing alt text.
func parseWordDocument(data []byte) wordParts {
	var wp wordParts
	if len(data) > message.MaxArchiveEntryBytes {
		return wp
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var vis, trk strings.Builder
	inDel, inIns := false, false
	runTarget := byte(0)
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "del":
				inDel = true
			case "ins":
				inIns = true
			case "t", "delText":
				if t.Name.Local == "delText" || inDel || inIns {
					runTarget = 2
				} else {
					runTarget = 1
				}
			case "docPr", "cNvPr":
				collectAltAttrs(t.Attr, &wp.alt)
			}
		case xml.CharData:
			switch runTarget {
			case 1:
				vis.Write(t)
			case 2:
				trk.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t", "delText":
				runTarget = 0
			case "del":
				inDel = false
			case "ins":
				inIns = false
			case "p":
				vis.WriteByte('\n')
				trk.WriteByte('\n')
			}
		}
		if vis.Len()+trk.Len() > message.MaxArchiveEntryBytes {
			break
		}
	}
	wp.visible = strings.TrimSpace(vis.String())
	wp.tracked = strings.TrimSpace(trk.String())
	return wp
}

func sortedNames(files map[string][]byte) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

func extractDocx(base, prefix string, data []byte, lim Limits) ([]message.Segment, error) {
	files, err := readZipEntries(data, lim)
	if err != nil {
		return nil, err
	}
	doc, ok := files["word/document.xml"]
	if !ok {
		return nil, fmt.Errorf("docx: %w word/document.xml", errMissingPart)
	}
	var segs []message.Segment
	wp := parseWordDocument(doc)
	docPart := prefix + "word/document.xml"
	if wp.visible != "" {
		segs = append(segs, message.Segment{
			Part:      docPart,
			FileName:  "document.xml",
			MediaType: "text/plain",
			Text:      wp.visible,
		})
	}
	if wp.tracked != "" {
		segs = append(segs, message.Segment{
			Part:      docPart,
			FileName:  "document.xml",
			MediaType: "text/plain",
			Text:      wp.tracked,
			Hidden:    true,
			Feature:   FeatureTrackedChange,
		})
	}
	if len(wp.alt) > 0 {
		segs = append(segs, message.Segment{
			Part:      docPart,
			FileName:  "document.xml",
			MediaType: "text/plain",
			Text:      strings.Join(wp.alt, "\n"),
			Hidden:    true,
			Feature:   FeatureAltText,
		})
	}
	for _, name := range sortedNames(files) {
		if !strings.HasPrefix(name, "word/") {
			continue
		}
		rest := strings.TrimPrefix(name, "word/")
		if strings.Contains(rest, "/") || !strings.HasSuffix(name, ".xml") {
			continue
		}
		var feature string
		switch {
		case strings.HasPrefix(rest, "header"):
			feature = FeatureHeader
		case strings.HasPrefix(rest, "footer"):
			feature = FeatureFooter
		default:
			continue
		}
		if text := xmlRuns(files[name], "t", "p"); text != "" {
			segs = append(segs, hiddenSegment(prefix+name, text, feature, "", 0))
		}
	}
	for _, extra := range []struct {
		part    string
		feature string
	}{
		{"word/footnotes.xml", FeatureFootnote},
		{"word/endnotes.xml", FeatureEndnote},
		{"word/comments.xml", FeatureComment},
	} {
		if text := xmlRuns(files[extra.part], "t", "p"); text != "" {
			segs = append(segs, hiddenSegment(prefix+extra.part, text, extra.feature, "", 0))
		}
	}
	segs = append(segs, extractEmbeddings(base, files, lim)...)
	return appendCoreProperties(segs, files, prefix), nil
}

func hiddenSegment(part, text, feature, sheet string, slide int) message.Segment {
	return message.Segment{
		Part:      part,
		FileName:  path.Base(part),
		MediaType: "text/plain",
		Text:      text,
		Hidden:    true,
		Feature:   feature,
		Sheet:     sheet,
		Slide:     slide,
	}
}

type xlsxSheet struct {
	name   string
	part   string
	hidden bool
}

type partRel struct {
	typ    string
	target string
}

func resolvePartTarget(baseDir, target string) string {
	target = strings.TrimPrefix(target, "/")
	for _, prefix := range []string{"xl/", "word/", "ppt/"} {
		if strings.HasPrefix(target, prefix) {
			return path.Clean(target)
		}
	}
	return path.Clean(path.Join(baseDir, target))
}

func parsePartRels(data []byte, baseDir string) []partRel {
	if len(data) == 0 || len(data) > message.MaxArchiveEntryBytes {
		return nil
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var rels []partRel
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "Relationship" {
			continue
		}
		var id, typ, target string
		for _, a := range start.Attr {
			switch a.Name.Local {
			case "Id":
				id = a.Value
			case "Type":
				typ = a.Value
			case "Target":
				target = a.Value
			}
		}
		if id != "" && target != "" {
			rels = append(rels, partRel{typ: typ, target: resolvePartTarget(baseDir, target)})
		}
		if len(rels) >= message.MaxArchiveEntries {
			break
		}
	}
	return rels
}

func extractXlsx(base, prefix string, data []byte, lim Limits) ([]message.Segment, error) {
	files, err := readZipEntries(data, lim)
	if err != nil {
		return nil, err
	}
	workbook, ok := files["xl/workbook.xml"]
	if !ok {
		return nil, fmt.Errorf("xlsx: %w xl/workbook.xml", errMissingPart)
	}
	shared := parseSharedStrings(files["xl/sharedStrings.xml"])
	rels := parseWorkbookRels(files["xl/_rels/workbook.xml.rels"])
	sheets, definedNames := parseWorkbook(workbook, rels)
	var segs []message.Segment
	usedComments := make(map[string]bool)
	for _, sh := range sheets {
		content, ok := files[sh.part]
		if !ok {
			continue
		}
		sc := parseSheet(content, shared)
		if sc.text != "" {
			seg := message.Segment{
				Part:      prefix + sh.part,
				FileName:  path.Base(sh.part),
				MediaType: "text/plain",
				Text:      sc.text,
				Sheet:     sh.name,
			}
			if sh.hidden {
				seg.Hidden = true
				seg.Feature = FeatureHiddenSheet
			}
			segs = append(segs, seg)
		}
		if len(sc.formulas) > 0 {
			segs = append(segs, message.Segment{
				Part:      prefix + sh.part,
				FileName:  path.Base(sh.part),
				MediaType: "text/plain",
				Text:      strings.Join(uniqueStrings(sc.formulas), "\n"),
				Sheet:     sh.name,
				Hidden:    true,
				Feature:   FeatureFormula,
			})
		}
		if len(sc.headers) > 0 {
			segs = append(segs, message.Segment{
				Part:      prefix + sh.part,
				FileName:  path.Base(sh.part),
				MediaType: "text/plain",
				Text:      strings.Join(sc.headers, "\n"),
				Sheet:     sh.name,
				Hidden:    true,
				Feature:   FeatureHeaderFooter,
			})
		}
		relData := files[sheetRelsPath(sh.part)]
		for _, rel := range parsePartRels(relData, path.Dir(sh.part)) {
			if !strings.HasSuffix(rel.typ, "/comments") && !strings.HasSuffix(rel.typ, "/threadedComments") {
				continue
			}
			usedComments[rel.target] = true
			cd, ok := files[rel.target]
			if !ok {
				continue
			}
			if text := parseCommentPart(cd); text != "" {
				segs = append(segs, hiddenSegment(prefix+rel.target, text, FeatureCellComment, sh.name, 0))
			}
		}
	}
	for _, name := range sortedNames(files) {
		if usedComments[name] || !isCommentPartName(name) {
			continue
		}
		if text := parseCommentPart(files[name]); text != "" {
			segs = append(segs, hiddenSegment(prefix+name, text, FeatureCellComment, "", 0))
		}
	}
	if len(definedNames) > 0 {
		segs = append(segs, message.Segment{
			Part:      prefix + "xl/workbook.xml",
			FileName:  "workbook.xml",
			MediaType: "text/plain",
			Text:      strings.Join(definedNames, "\n"),
			Hidden:    true,
			Feature:   FeatureDefinedName,
		})
	}
	for _, name := range sortedNames(files) {
		if !strings.HasPrefix(name, "xl/drawings/") || !strings.HasSuffix(name, ".xml") {
			continue
		}
		if alt := collectAltText(files[name]); len(alt) > 0 {
			segs = append(segs, hiddenSegment(prefix+name, strings.Join(alt, "\n"), FeatureAltText, "", 0))
		}
	}
	segs = append(segs, extractEmbeddings(base, files, lim)...)
	return appendCoreProperties(segs, files, prefix), nil
}

func uniqueStrings(list []string) []string {
	seen := make(map[string]bool, len(list))
	out := make([]string, 0, len(list))
	for _, s := range list {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

func sheetRelsPath(part string) string {
	return path.Join(path.Dir(part), "_rels", path.Base(part)+".rels")
}

func isCommentPartName(name string) bool {
	if strings.HasPrefix(name, "xl/threadedComments/") && strings.HasSuffix(name, ".xml") {
		return true
	}
	if !strings.HasPrefix(name, "xl/comments") || !strings.HasSuffix(name, ".xml") {
		return false
	}
	rest := strings.TrimPrefix(name, "xl/comments")
	rest = strings.TrimSuffix(rest, ".xml")
	_, err := strconv.Atoi(rest)
	return err == nil
}

func parseCommentPart(data []byte) string {
	if len(data) == 0 || len(data) > message.MaxArchiveEntryBytes {
		return ""
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var b strings.Builder
	depth := 0
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "t" || t.Name.Local == "text" {
				depth++
			}
		case xml.CharData:
			if depth > 0 {
				b.Write(t)
			}
		case xml.EndElement:
			if t.Name.Local == "t" || t.Name.Local == "text" {
				if depth > 0 {
					depth--
				}
				if depth == 0 {
					b.WriteByte('\n')
				}
			}
		}
		if b.Len() > message.MaxArchiveEntryBytes {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func parseSharedStrings(data []byte) []string {
	if len(data) == 0 || len(data) > message.MaxArchiveEntryBytes {
		return nil
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var out []string
	var cur strings.Builder
	inSi, inT := false, false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "si":
				inSi = true
				cur.Reset()
			case "t":
				if inSi {
					inT = true
				}
			}
		case xml.CharData:
			if inSi && inT {
				cur.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				inT = false
			case "si":
				if inSi {
					out = append(out, cur.String())
					inSi = false
				}
			}
		}
		if len(out) >= message.MaxArchiveEntries {
			break
		}
	}
	return out
}

func parseWorkbookRels(data []byte) map[string]string {
	rels := make(map[string]string)
	if len(data) == 0 || len(data) > message.MaxArchiveEntryBytes {
		return rels
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "Relationship" {
			continue
		}
		var id, target string
		for _, a := range start.Attr {
			switch a.Name.Local {
			case "Id":
				id = a.Value
			case "Target":
				target = a.Value
			}
		}
		if id != "" && target != "" {
			rels[id] = resolvePartTarget("xl", target)
		}
		if len(rels) >= message.MaxArchiveEntries {
			break
		}
	}
	return rels
}

func parseWorkbook(data []byte, rels map[string]string) ([]xlsxSheet, []string) {
	if len(data) == 0 || len(data) > message.MaxArchiveEntryBytes {
		return nil, nil
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var sheets []xlsxSheet
	var defined []string
	var cur strings.Builder
	inDef := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "sheet":
				var name, rid, state string
				for _, a := range t.Attr {
					switch {
					case a.Name.Local == "name":
						name = a.Value
					case a.Name.Local == "id" && a.Name.Space != "":
						rid = a.Value
					case a.Name.Local == "state":
						state = a.Value
					}
				}
				if part := rels[rid]; name != "" && part != "" {
					sheets = append(sheets, xlsxSheet{
						name:   name,
						part:   part,
						hidden: state == "hidden" || state == "veryHidden",
					})
				}
			case "definedName":
				inDef = true
				cur.Reset()
			}
		case xml.CharData:
			if inDef {
				cur.Write(t)
			}
		case xml.EndElement:
			if t.Name.Local == "definedName" && inDef {
				if s := strings.TrimSpace(cur.String()); s != "" {
					defined = append(defined, s)
				}
				inDef = false
			}
		}
		if len(sheets) >= message.MaxArchiveEntries || len(defined) >= message.MaxArchiveEntries {
			break
		}
	}
	return sheets, defined
}

type sheetContent struct {
	text     string
	formulas []string
	headers  []string
}

// parseSheet extracts string cell values, formulas and header/footer text from
// one worksheet. Numeric cell values are skipped.
func parseSheet(data []byte, shared []string) sheetContent {
	var res sheetContent
	if len(data) > message.MaxArchiveEntryBytes {
		return res
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var out, cell, val, formula, hf strings.Builder
	inCell, inVal, inText, inFormula, inHeaderFooter := false, false, false, false, false
	cellType, formulaType, formulaSi := "", "", ""
	sharedMaster := make(map[string]string)
	flushCell := func() {
		if !inCell {
			return
		}
		var s string
		switch cellType {
		case "s":
			if idx, err := strconv.Atoi(strings.TrimSpace(val.String())); err == nil && idx >= 0 && idx < len(shared) {
				s = shared[idx]
			}
		case "inlineStr":
			s = cell.String()
		case "str":
			s = val.String()
		}
		if s = strings.TrimSpace(s); s != "" {
			if out.Len() > 0 && lastByte(out.String()) != '\n' {
				out.WriteByte(' ')
			}
			out.WriteString(s)
		}
		cell.Reset()
		val.Reset()
		cellType = ""
		inCell, inVal, inText = false, false, false
	}
	appendHeader := func() {
		if s := strings.TrimSpace(hf.String()); s != "" {
			res.headers = append(res.headers, s)
		}
		hf.Reset()
	}
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "c":
				flushCell()
				inCell = true
				cellType = ""
				for _, a := range t.Attr {
					if a.Name.Local == "t" {
						cellType = a.Value
					}
				}
			case "v":
				if inCell {
					inVal = true
				}
			case "t":
				if inCell {
					inText = true
				}
			case "f":
				if inCell {
					inFormula = true
					formula.Reset()
					formulaType, formulaSi = "", ""
					for _, a := range t.Attr {
						switch a.Name.Local {
						case "t":
							formulaType = a.Value
						case "si":
							formulaSi = a.Value
						}
					}
				}
			case "oddHeader", "oddFooter", "evenHeader", "evenFooter", "firstHeader", "firstFooter":
				inHeaderFooter = true
				hf.Reset()
			}
		case xml.CharData:
			if inVal {
				val.Write(t)
			}
			if inText {
				cell.Write(t)
			}
			if inFormula {
				formula.Write(t)
			}
			if inHeaderFooter {
				hf.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "v":
				inVal = false
			case "t":
				inText = false
			case "f":
				if inFormula {
					inFormula = false
					s := strings.TrimSpace(formula.String())
					if s != "" {
						if formulaType == "shared" && formulaSi != "" {
							sharedMaster[formulaSi] = s
						}
						res.formulas = append(res.formulas, s)
					} else if formulaSi != "" {
						if master := sharedMaster[formulaSi]; master != "" {
							res.formulas = append(res.formulas, master)
						}
					}
					formulaType, formulaSi = "", ""
				}
			case "c":
				flushCell()
			case "row":
				if out.Len() > 0 && lastByte(out.String()) != '\n' {
					out.WriteByte('\n')
				}
			case "oddHeader", "oddFooter", "evenHeader", "evenFooter", "firstHeader", "firstFooter":
				if inHeaderFooter {
					inHeaderFooter = false
					appendHeader()
				}
			}
		}
		if out.Len() > message.MaxArchiveEntryBytes {
			break
		}
	}
	flushCell()
	res.text = strings.TrimSpace(out.String())
	return res
}

func lastByte(s string) byte {
	if s == "" {
		return 0
	}
	return s[len(s)-1]
}

func slideNumber(name string) int {
	rest := strings.TrimPrefix(name, "ppt/slides/slide")
	rest = strings.TrimSuffix(rest, ".xml")
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func notesSlideNumber(name string) int {
	rest := strings.TrimPrefix(name, "ppt/notesSlides/notesSlide")
	rest = strings.TrimSuffix(rest, ".xml")
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func parseSlideSize(data []byte) (int64, int64) {
	if len(data) == 0 || len(data) > message.MaxArchiveEntryBytes {
		return 0, 0
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		start, ok := tok.(xml.StartElement)
		if !ok || start.Name.Local != "sldSz" {
			continue
		}
		var cx, cy int64
		for _, a := range start.Attr {
			switch a.Name.Local {
			case "cx":
				cx, _ = strconv.ParseInt(a.Value, 10, 64)
			case "cy":
				cy, _ = strconv.ParseInt(a.Value, 10, 64)
			}
		}
		return cx, cy
	}
	return 0, 0
}

type slideContent struct {
	visible  []string
	offSlide []string
	alt      []string
	hidden   bool
}

func isShapeElement(local string) bool {
	switch local {
	case "sp", "pic", "graphicFrame", "cxnSp", "grpSp":
		return true
	}
	return false
}

// parseSlide separates visible shape text from off-slide shapes, collects alt
// text, and reports a hidden slide.
func parseSlide(data []byte, slideW, slideH int64) slideContent {
	var sc slideContent
	if len(data) > message.MaxArchiveEntryBytes {
		return sc
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	var vis, off, shape strings.Builder
	inShape, inRun, offSet := false, false, false
	shapeDepth := 0
	var offX, offY int64
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "sld" {
				for _, a := range t.Attr {
					if a.Name.Local == "show" && a.Value == "0" {
						sc.hidden = true
					}
				}
			}
			if isShapeElement(t.Name.Local) {
				if !inShape {
					inShape = true
					shape.Reset()
					offSet = false
					offX, offY = 0, 0
				}
				shapeDepth++
			}
			if t.Name.Local == "off" && inShape && !offSet {
				offSet = true
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "x":
						offX, _ = strconv.ParseInt(a.Value, 10, 64)
					case "y":
						offY, _ = strconv.ParseInt(a.Value, 10, 64)
					}
				}
			}
			if t.Name.Local == "t" && inShape {
				inRun = true
			}
			if t.Name.Local == "docPr" || t.Name.Local == "cNvPr" {
				collectAltAttrs(t.Attr, &sc.alt)
			}
		case xml.CharData:
			if inShape && inRun {
				shape.Write(t)
			}
		case xml.EndElement:
			if t.Name.Local == "t" {
				inRun = false
			}
			if t.Name.Local == "p" && inShape {
				shape.WriteByte('\n')
			}
			if isShapeElement(t.Name.Local) {
				shapeDepth--
				if shapeDepth <= 0 {
					inShape = false
					shapeDepth = 0
					if s := strings.TrimSpace(shape.String()); s != "" {
						if slideW > 0 && slideH > 0 && offSet &&
							(offX < 0 || offY < 0 || offX >= slideW || offY >= slideH) {
							off.WriteString(s)
							off.WriteByte('\n')
						} else {
							vis.WriteString(s)
							vis.WriteByte('\n')
						}
					}
				}
			}
		}
		if vis.Len()+off.Len() > message.MaxArchiveEntryBytes {
			break
		}
	}
	sc.visible = splitLines(vis.String())
	sc.offSlide = splitLines(off.String())
	return sc
}

func splitLines(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			out = append(out, line)
		}
	}
	return out
}

func extractPptx(base, prefix string, data []byte, lim Limits) ([]message.Segment, error) {
	files, err := readZipEntries(data, lim)
	if err != nil {
		return nil, err
	}
	presentation, ok := files["ppt/presentation.xml"]
	if !ok {
		return nil, fmt.Errorf("pptx: %w ppt/presentation.xml", errMissingPart)
	}
	slideW, slideH := parseSlideSize(presentation)
	var slideNames []string
	for name := range files {
		if strings.HasPrefix(name, "ppt/slides/slide") && strings.HasSuffix(name, ".xml") {
			rest := strings.TrimPrefix(name, "ppt/slides/")
			if !strings.Contains(rest, "/") {
				slideNames = append(slideNames, name)
			}
		}
	}
	sort.Slice(slideNames, func(i, j int) bool {
		ni, nj := slideNumber(slideNames[i]), slideNumber(slideNames[j])
		if ni != nj {
			return ni < nj
		}
		return slideNames[i] < slideNames[j]
	})
	var segs []message.Segment
	for _, name := range slideNames {
		n := slideNumber(name)
		sc := parseSlide(files[name], slideW, slideH)
		if sc.hidden {
			all := append(append([]string{}, sc.visible...), sc.offSlide...)
			if len(all) > 0 {
				segs = append(segs, hiddenSegment(prefix+name, strings.Join(all, "\n"), FeatureHiddenSlide, "", n))
			}
		} else {
			if len(sc.visible) > 0 {
				segs = append(segs, message.Segment{
					Part:      prefix + name,
					FileName:  path.Base(name),
					MediaType: "text/plain",
					Text:      strings.Join(sc.visible, "\n"),
					Slide:     n,
				})
			}
			if len(sc.offSlide) > 0 {
				segs = append(segs, hiddenSegment(prefix+name, strings.Join(sc.offSlide, "\n"), FeatureOffSlide, "", n))
			}
		}
		if len(sc.alt) > 0 {
			segs = append(segs, hiddenSegment(prefix+name, strings.Join(sc.alt, "\n"), FeatureAltText, "", n))
		}
	}
	for _, name := range sortedNames(files) {
		if !strings.HasPrefix(name, "ppt/notesSlides/notesSlide") || !strings.HasSuffix(name, ".xml") {
			continue
		}
		if strings.Contains(strings.TrimPrefix(name, "ppt/notesSlides/"), "/") {
			continue
		}
		if text := xmlRuns(files[name], "t", "p"); text != "" {
			segs = append(segs, hiddenSegment(prefix+name, text, FeatureNotes, "", notesSlideNumber(name)))
		}
	}
	segs = append(segs, extractEmbeddings(base, files, lim)...)
	return appendCoreProperties(segs, files, prefix), nil
}

// extractEmbeddings scans embedded object entries (OOXML, zip and text files)
// under an embeddings directory with the shared bounded archive walk. Legacy
// binary OLE objects are skipped.
func extractEmbeddings(base string, files map[string][]byte, lim Limits) []message.Segment {
	var segs []message.Segment
	for _, name := range sortedNames(files) {
		if !strings.Contains(name, "/embeddings/") {
			continue
		}
		data := files[name]
		switch strings.ToLower(path.Ext(name)) {
		case ".zip", ".docx", ".xlsx", ".pptx":
			walked := message.ExtractArchivePartWithLimits(message.Part{
				Path:      base + "!" + name,
				FileName:  path.Base(name),
				MediaType: "application/zip",
				Content:   data,
			}, archiveLimits(lim))
			for _, seg := range walked {
				seg.Hidden = true
				seg.Feature = FeatureEmbeddedObject
				segs = append(segs, seg)
			}
		case ".txt", ".md", ".xml", ".csv", ".json":
			if len(data) <= lim.MaxEntryBytes {
				segs = append(segs, message.Segment{
					Part:      base + "!" + name,
					FileName:  path.Base(name),
					MediaType: "text/plain",
					Text:      message.DecodeText(data, ""),
					Hidden:    true,
					Feature:   FeatureEmbeddedObject,
				})
			}
		}
	}
	return segs
}
