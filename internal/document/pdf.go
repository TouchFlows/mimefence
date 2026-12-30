package document

import (
	"bytes"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/TouchFlows/mimefence/internal/message"
)

// pdfMinFontSize is the fixed tiny-text threshold in points. The decision was
// to keep it a fixed value rather than a per-document setting.
const pdfMinFontSize = 1.0

var (
	pdfCatalogRe      = regexp.MustCompile(`/Type\s*/Catalog\b`)
	pdfMediaBoxRe     = regexp.MustCompile(`/MediaBox\s*\[\s*(-?[0-9.]+)\s+(-?[0-9.]+)\s+(-?[0-9.]+)\s+(-?[0-9.]+)\s*\]`)
	pdfParentRe       = regexp.MustCompile(`/Parent\s+(\d+)\s+\d+\s+R`)
	pdfAnnotsArrayRe  = regexp.MustCompile(`/Annots\s*\[([^\]]*)\]`)
	pdfAnnotsRefRe    = regexp.MustCompile(`/Annots\s+(\d+)\s+\d+\s+R`)
	pdfRefRe          = regexp.MustCompile(`(\d+)\s+\d+\s+R`)
	pdfPropertiesRe   = regexp.MustCompile(`/Properties\s*<<([^>]*)>>`)
	pdfPropRefRe      = regexp.MustCompile(`/([^\s/<>\[\]()]+)\s+(\d+)\s+\d+\s+R`)
	pdfResourcesRefRe = regexp.MustCompile(`/Resources\s+(\d+)\s+\d+\s+R`)
	pdfOCPropsRefRe   = regexp.MustCompile(`/OCProperties\s+(\d+)\s+\d+\s+R`)
	pdfOFFRe          = regexp.MustCompile(`/OFF\s*\[([^\]]*)\]`)
	pdfONRe           = regexp.MustCompile(`/ON\s*\[([^\]]*)\]`)
	pdfOCGsRe         = regexp.MustCompile(`/OCGs\s*\[([^\]]*)\]`)
	pdfBaseStateRe    = regexp.MustCompile(`/BaseState\s*/(\w+)`)
)

type pdfBox struct {
	minX, minY, maxX, maxY float64
	ok                     bool
}

type pdfColor struct {
	kind string
	v    [4]float64
}

func (c pdfColor) white() bool {
	switch c.kind {
	case "gray":
		return c.v[0] >= 0.9
	case "rgb":
		return c.v[0] >= 0.9 && c.v[1] >= 0.9 && c.v[2] >= 0.9
	case "cmyk":
		return c.v[0] <= 0.1 && c.v[1] <= 0.1 && c.v[2] <= 0.1 && c.v[3] <= 0.1
	}
	return false
}

type pdfStyle struct {
	fontSize   float64
	renderMode int
	color      pdfColor
}

type pdfTextRun struct {
	text  string
	x, y  float64
	style pdfStyle
	layer bool
}

type pdfOperand struct {
	kind byte // 'n' number, 's' string, 'm' name
	num  float64
	str  string
}

// extractPDFDocument extracts visible and hidden PDF text with page numbers.
// It reuses the message PDF object and stream helpers with the same limits.
func extractPDFDocument(p message.Part, lim Limits) []message.Segment {
	if len(p.Content) == 0 || len(p.Content) > lim.MaxFileBytes {
		return nil
	}
	objs := message.ParsePDFObjects(p.Content)
	pages := message.PDFPages(objs)
	offLayers := pdfOffLayers(objs)
	used := 0
	streams := 0
	var segs []message.Segment

	decodeStream := func(ref int) []byte {
		if streams >= lim.MaxPDFStreams {
			return nil
		}
		o, ok := objs[ref]
		if !ok || !o.HasStream {
			return nil
		}
		streams++
		flate, filtered := message.PDFStreamFlate(o.Dict)
		if filtered && !flate {
			return nil
		}
		remaining := lim.MaxPDFTotalBytes - used
		if remaining <= 0 {
			return nil
		}
		limit := lim.MaxPDFStreamBytes
		if remaining < limit {
			limit = remaining
		}
		decoded := message.DecodePDFStream(o.Stream, flate, limit)
		if len(decoded) == 0 {
			return nil
		}
		if len(decoded) > remaining {
			decoded = decoded[:remaining]
		}
		used += len(decoded)
		if !message.LooksLikePDFContentStream(decoded) {
			return nil
		}
		return decoded
	}

	if len(pages) > 0 {
		for idx, pg := range pages {
			pageNum := idx + 1
			obj, ok := objs[pg.Object]
			if !ok {
				continue
			}
			box := pdfMediaBox(objs, pg.Object)
			props := pdfPageProperties(objs, obj.Dict)
			var runs []pdfTextRun
			for _, ref := range pg.Contents {
				decoded := decodeStream(ref)
				if len(decoded) == 0 {
					continue
				}
				runs = append(runs, interpretPDFContent(decoded, props, offLayers)...)
			}
			segs = append(segs, pdfRunsToSegments(p, pageNum, runs, box)...)
			if texts := pdfPageAnnotations(objs, obj.Dict); len(texts) > 0 {
				segs = append(segs, message.Segment{
					Part:      p.Path,
					FileName:  p.FileName,
					MediaType: "text/plain",
					Text:      strings.Join(uniqueStrings(texts), "\n"),
					Hidden:    true,
					Feature:   FeaturePDFAnnotation,
					Page:      pageNum,
				})
			}
		}
		return segs
	}

	// Fallback for a PDF without a readable page tree: scan object streams in
	// object-number order with no page number.
	keys := make([]int, 0, len(objs))
	for k := range objs {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	var runs []pdfTextRun
	for _, ref := range keys {
		decoded := decodeStream(ref)
		if len(decoded) == 0 {
			continue
		}
		runs = append(runs, interpretPDFContent(decoded, nil, nil)...)
	}
	return pdfRunsToSegments(p, 0, runs, pdfBox{})
}

func pdfRunsToSegments(p message.Part, page int, runs []pdfTextRun, box pdfBox) []message.Segment {
	var visible, hiddenText, offPage, layer []string
	for _, r := range runs {
		t := strings.TrimSpace(r.text)
		if t == "" {
			continue
		}
		white := r.style.color.white()
		tiny := r.style.fontSize > 0 && r.style.fontSize < pdfMinFontSize
		switch {
		case r.layer:
			layer = append(layer, t)
		case r.style.renderMode == 3 || white || tiny:
			hiddenText = append(hiddenText, t)
		case box.ok && (r.x < box.minX || r.y < box.minY || r.x > box.maxX || r.y > box.maxY):
			offPage = append(offPage, t)
		default:
			visible = append(visible, t)
		}
	}
	var segs []message.Segment
	add := func(lines []string, feature string) {
		if len(lines) == 0 {
			return
		}
		seg := message.Segment{
			Part:      p.Path,
			FileName:  p.FileName,
			MediaType: "text/plain",
			Text:      strings.Join(lines, "\n"),
			Page:      page,
		}
		if feature != "" {
			seg.Hidden = true
			seg.Feature = feature
		}
		segs = append(segs, seg)
	}
	add(visible, "")
	add(hiddenText, FeaturePDFHiddenText)
	add(offPage, FeaturePDFOffPage)
	add(layer, FeaturePDFLayer)
	return segs
}

func pdfMediaBox(objs map[int]message.PDFObject, ref int) pdfBox {
	seen := make(map[int]bool)
	for depth := 0; depth < 8 && ref > 0 && !seen[ref]; depth++ {
		seen[ref] = true
		obj, ok := objs[ref]
		if !ok {
			return pdfBox{}
		}
		if m := pdfMediaBoxRe.FindSubmatch(obj.Dict); m != nil {
			var vals [4]float64
			for i := 0; i < 4; i++ {
				vals[i], _ = strconv.ParseFloat(string(m[i+1]), 64)
			}
			return pdfBox{minX: vals[0], minY: vals[1], maxX: vals[2], maxY: vals[3], ok: true}
		}
		pm := pdfParentRe.FindSubmatch(obj.Dict)
		if pm == nil {
			return pdfBox{}
		}
		ref, _ = strconv.Atoi(string(pm[1]))
	}
	return pdfBox{}
}

func pdfOffLayers(objs map[int]message.PDFObject) map[int]bool {
	var catalog []byte
	keys := make([]int, 0, len(objs))
	for k := range objs {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	for _, k := range keys {
		if pdfCatalogRe.Match(objs[k].Dict) {
			catalog = objs[k].Dict
			break
		}
	}
	if catalog == nil {
		return nil
	}
	oc := catalog
	if m := pdfOCPropsRefRe.FindSubmatch(catalog); m != nil {
		if ref, err := strconv.Atoi(string(m[1])); err == nil {
			if obj, ok := objs[ref]; ok {
				oc = append(append([]byte(nil), catalog...), obj.Dict...)
			}
		}
	}
	off := make(map[int]bool)
	if m := pdfOFFRe.FindSubmatch(oc); m != nil {
		for _, rm := range pdfRefRe.FindAllSubmatch(m[1], -1) {
			if ref, err := strconv.Atoi(string(rm[1])); err == nil {
				off[ref] = true
			}
		}
	}
	if m := pdfBaseStateRe.FindSubmatch(oc); m != nil && string(m[1]) == "OFF" {
		on := make(map[int]bool)
		if om := pdfONRe.FindSubmatch(oc); om != nil {
			for _, rm := range pdfRefRe.FindAllSubmatch(om[1], -1) {
				if ref, err := strconv.Atoi(string(rm[1])); err == nil {
					on[ref] = true
				}
			}
		}
		if gm := pdfOCGsRe.FindSubmatch(oc); gm != nil {
			for _, rm := range pdfRefRe.FindAllSubmatch(gm[1], -1) {
				if ref, err := strconv.Atoi(string(rm[1])); err == nil && !on[ref] {
					off[ref] = true
				}
			}
		}
	}
	if len(off) == 0 {
		return nil
	}
	return off
}

func pdfPageProperties(objs map[int]message.PDFObject, pageDict []byte) map[string]int {
	res := pageDict
	if m := pdfResourcesRefRe.FindSubmatch(pageDict); m != nil {
		if ref, err := strconv.Atoi(string(m[1])); err == nil {
			if obj, ok := objs[ref]; ok {
				res = append(append([]byte(nil), pageDict...), obj.Dict...)
			}
		}
	}
	m := pdfPropertiesRe.FindSubmatch(res)
	if m == nil {
		return nil
	}
	props := make(map[string]int)
	for _, rm := range pdfPropRefRe.FindAllSubmatch(m[1], -1) {
		if ref, err := strconv.Atoi(string(rm[2])); err == nil {
			props[string(rm[1])] = ref
		}
	}
	return props
}

func pdfPageAnnotations(objs map[int]message.PDFObject, pageDict []byte) []string {
	var refs []int
	if m := pdfAnnotsArrayRe.FindSubmatch(pageDict); m != nil {
		for _, rm := range pdfRefRe.FindAllSubmatch(m[1], -1) {
			if ref, err := strconv.Atoi(string(rm[1])); err == nil {
				refs = append(refs, ref)
			}
		}
	} else if m := pdfAnnotsRefRe.FindSubmatch(pageDict); m != nil {
		if ref, err := strconv.Atoi(string(m[1])); err == nil {
			refs = append(refs, ref)
		}
	}
	var texts []string
	for _, ref := range refs {
		obj, ok := objs[ref]
		if !ok {
			continue
		}
		if s := pdfDictString(obj.Dict, "/Contents"); s != "" {
			texts = append(texts, s)
		}
	}
	return texts
}

func pdfDictString(dict []byte, key string) string {
	idx := bytes.Index(dict, []byte(key))
	if idx < 0 {
		return ""
	}
	i := idx + len(key)
	for i < len(dict) && (dict[i] == ' ' || dict[i] == '\r' || dict[i] == '\n' || dict[i] == '\t') {
		i++
	}
	if i >= len(dict) {
		return ""
	}
	switch dict[i] {
	case '(':
		s, _ := message.ReadPDFLiteral(dict, i)
		return strings.TrimSpace(s)
	case '<':
		if i+1 < len(dict) && dict[i+1] == '<' {
			return ""
		}
		s, _ := message.ReadPDFHex(dict, i)
		return strings.TrimSpace(s)
	}
	return ""
}

// interpretPDFContent runs a bounded PDF content stream interpreter that
// tracks font size, text render mode, fill colour, text position and optional
// content layer state.
func interpretPDFContent(data []byte, props map[string]int, offLayers map[int]bool) []pdfTextRun {
	var runs []pdfTextRun
	var ops []pdfOperand
	var arr strings.Builder
	inArray := false
	st := pdfStyle{color: pdfColor{kind: "gray"}}
	x, y, leading := 0.0, 0.0, 0.0
	layerStack := []bool{}
	layerHidden := 0

	lastNum := func() (float64, bool) {
		for i := len(ops) - 1; i >= 0; i-- {
			if ops[i].kind == 'n' {
				return ops[i].num, true
			}
		}
		return 0, false
	}
	nums := func() []float64 {
		var out []float64
		for _, o := range ops {
			if o.kind == 'n' {
				out = append(out, o.num)
			}
		}
		return out
	}
	lastString := func() string {
		for i := len(ops) - 1; i >= 0; i-- {
			if ops[i].kind == 's' {
				return ops[i].str
			}
		}
		return ""
	}
	setColor := func(ns []float64) {
		switch len(ns) {
		case 1:
			st.color = pdfColor{kind: "gray", v: [4]float64{ns[0]}}
		case 3:
			st.color = pdfColor{kind: "rgb", v: [4]float64{ns[0], ns[1], ns[2]}}
		case 4:
			st.color = pdfColor{kind: "cmyk", v: [4]float64{ns[0], ns[1], ns[2], ns[3]}}
		default:
			st.color = pdfColor{kind: "other"}
		}
	}
	emit := func(s string) {
		if s == "" {
			return
		}
		runs = append(runs, pdfTextRun{text: s, x: x, y: y, style: st, layer: layerHidden > 0})
	}

	i := 0
	for i < len(data) {
		c := data[i]
		if message.IsPDFSpace(c) {
			i++
			continue
		}
		if c == '%' {
			for i < len(data) && data[i] != '\n' && data[i] != '\r' {
				i++
			}
			continue
		}
		if inArray {
			switch c {
			case '(':
				s, next := message.ReadPDFLiteral(data, i)
				arr.WriteString(s)
				i = next
			case '<':
				if i+1 < len(data) && data[i+1] != '<' {
					s, next := message.ReadPDFHex(data, i)
					arr.WriteString(s)
					i = next
				} else {
					i += 2
				}
			case ']':
				ops = append(ops, pdfOperand{kind: 's', str: arr.String()})
				arr.Reset()
				inArray = false
				i++
			case '/':
				i++
				for i < len(data) && !message.IsPDFSpace(data[i]) && !message.IsPDFDelimiter(data[i]) {
					i++
				}
			default:
				if c == '-' || c == '+' || c == '.' || (c >= '0' && c <= '9') {
					start := i
					i++
					for i < len(data) && (data[i] == '.' || data[i] == '-' || (data[i] >= '0' && data[i] <= '9')) {
						i++
					}
					if v, err := strconv.ParseFloat(string(data[start:i]), 64); err == nil && v <= -120 {
						arr.WriteByte(' ')
					}
				} else {
					i++
				}
			}
			continue
		}
		switch c {
		case '(':
			s, next := message.ReadPDFLiteral(data, i)
			ops = append(ops, pdfOperand{kind: 's', str: s})
			i = next
		case '<':
			if i+1 < len(data) && data[i+1] == '<' {
				depth := 0
				j := i
				for j < len(data) {
					if j+1 < len(data) && data[j] == '<' && data[j+1] == '<' {
						depth++
						j += 2
						continue
					}
					if j+1 < len(data) && data[j] == '>' && data[j+1] == '>' {
						depth--
						j += 2
						if depth == 0 {
							break
						}
						continue
					}
					j++
				}
				i = j
				continue
			}
			s, next := message.ReadPDFHex(data, i)
			ops = append(ops, pdfOperand{kind: 's', str: s})
			i = next
		case '[':
			inArray = true
			arr.Reset()
			i++
		case '/':
			j := i + 1
			for j < len(data) && !message.IsPDFSpace(data[j]) && !message.IsPDFDelimiter(data[j]) {
				j++
			}
			ops = append(ops, pdfOperand{kind: 'm', str: string(data[i+1 : j])})
			i = j
		case '{', '}', ')', ']', '>':
			i++
		default:
			start := i
			for i < len(data) && !message.IsPDFSpace(data[i]) && !message.IsPDFDelimiter(data[i]) {
				i++
			}
			if i == start {
				i++
				continue
			}
			tok := string(data[start:i])
			if v, err := strconv.ParseFloat(tok, 64); err == nil {
				ops = append(ops, pdfOperand{kind: 'n', num: v})
				continue
			}
			switch tok {
			case "BT":
				x, y = 0, 0
			case "Tf":
				if v, ok := lastNum(); ok && v > 0 {
					st.fontSize = v
				}
			case "Tr":
				if v, ok := lastNum(); ok {
					st.renderMode = int(v)
				}
			case "g":
				if v, ok := lastNum(); ok {
					st.color = pdfColor{kind: "gray", v: [4]float64{v}}
				}
			case "rg", "k", "sc", "scn":
				setColor(nums())
			case "Td":
				ns := nums()
				if len(ns) >= 2 {
					x += ns[len(ns)-2]
					y += ns[len(ns)-1]
				}
			case "TD":
				ns := nums()
				if len(ns) >= 2 {
					x += ns[len(ns)-2]
					y += ns[len(ns)-1]
					leading = -ns[len(ns)-1]
				}
			case "Tm":
				ns := nums()
				if len(ns) >= 6 {
					x = ns[len(ns)-2]
					y = ns[len(ns)-1]
				}
			case "TL":
				if v, ok := lastNum(); ok {
					leading = v
				}
			case "T*":
				y -= leading
			case "Tj":
				emit(lastString())
			case "'", "\"":
				y -= leading
				emit(lastString())
			case "TJ":
				emit(lastString())
			case "BDC":
				hidden := false
				if len(ops) >= 2 && ops[len(ops)-2].kind == 'm' && ops[len(ops)-2].str == "OC" && ops[len(ops)-1].kind == 'm' {
					if ref, ok := props[ops[len(ops)-1].str]; ok && offLayers[ref] {
						hidden = true
					}
				}
				layerStack = append(layerStack, hidden)
				if hidden {
					layerHidden++
				}
			case "BMC":
				layerStack = append(layerStack, false)
			case "EMC":
				if n := len(layerStack); n > 0 {
					if layerStack[n-1] {
						layerHidden--
					}
					layerStack = layerStack[:n-1]
				}
			}
			ops = ops[:0]
		}
	}
	return runs
}
