package message

import (
	"html"
	"sort"
	"strconv"
	"strings"
)

type htmlSegment struct {
	Text   string
	Hidden bool
	Offset int
	Line   int
}

type htmlAttr struct {
	Name  string
	Value string
}

type stackEntry struct {
	Tag    string
	Hidden bool
}

var voidElements = map[string]bool{
	"area": true, "base": true, "br": true, "col": true, "embed": true,
	"hr": true, "img": true, "input": true, "link": true, "meta": true,
	"param": true, "source": true, "track": true, "wbr": true,
}

// skipContainers hold code or document metadata, not rendered body text.
var skipContainers = map[string]bool{
	"script": true, "style": true, "head": true, "title": true,
}

// hiddenContainers are not painted in a normal HTML view.
var hiddenContainers = map[string]bool{
	"template": true, "noscript": true,
}

// blockElements start a new text block. Text across inline elements such as
// <b> stays in one segment so a word split by a tag is still matched.
var blockElements = map[string]bool{
	"address": true, "article": true, "aside": true, "blockquote": true,
	"br": true, "dd": true, "div": true, "dl": true, "dt": true,
	"fieldset": true, "figcaption": true, "figure": true, "footer": true,
	"form": true, "h1": true, "h2": true, "h3": true, "h4": true,
	"h5": true, "h6": true, "header": true, "hr": true, "li": true,
	"main": true, "nav": true, "ol": true, "p": true, "pre": true,
	"section": true, "table": true, "tbody": true, "td": true,
	"tfoot": true, "th": true, "thead": true, "tr": true, "ul": true,
}

// analyzeHTML scans HTML into text segments and marks concealed text. It is a
// small tolerant tokenizer, not a full HTML parser.
func analyzeHTML(raw string) []htmlSegment {
	lineStarts := []int{0}
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\n' {
			lineStarts = append(lineStarts, i+1)
		}
	}
	lineAt := func(offset int) int {
		return sort.Search(len(lineStarts), func(i int) bool { return lineStarts[i] > offset })
	}

	var segs []htmlSegment
	var pending strings.Builder
	pendingHidden := false
	pendingOffset := 0
	flush := func() {
		text := strings.TrimSpace(pending.String())
		pending.Reset()
		if text == "" {
			return
		}
		segs = append(segs, htmlSegment{
			Text:   text,
			Hidden: pendingHidden,
			Offset: pendingOffset,
			Line:   lineAt(pendingOffset),
		})
	}
	add := func(text string, hidden bool, offset int) {
		if pending.Len() > 0 && pendingHidden != hidden {
			flush()
		}
		if pending.Len() == 0 {
			pendingHidden = hidden
			pendingOffset = offset
		}
		pending.WriteString(text)
	}
	addHidden := func(text string, offset int) {
		if strings.TrimSpace(text) == "" {
			return
		}
		flush()
		add(text, true, offset)
	}
	var stack []stackEntry
	isHidden := func() bool {
		for _, e := range stack {
			if e.Hidden {
				return true
			}
		}
		return false
	}

	i := 0
	for i < len(raw) {
		if raw[i] != '<' {
			end := len(raw)
			if j := strings.IndexByte(raw[i:], '<'); j >= 0 {
				end = i + j
			}
			add(html.UnescapeString(raw[i:end]), isHidden(), i)
			i = end
			continue
		}

		if strings.HasPrefix(raw[i:], "<!--") {
			rest := raw[i+4:]
			if j := strings.Index(rest, "-->"); j >= 0 {
				addHidden(html.UnescapeString(rest[:j]), i)
				i += 4 + j + 3
			} else {
				addHidden(html.UnescapeString(rest), i)
				i = len(raw)
			}
			continue
		}

		if i+1 < len(raw) && (raw[i+1] == '!' || raw[i+1] == '?') {
			if j := strings.IndexByte(raw[i:], '>'); j >= 0 {
				i += j + 1
			} else {
				i = len(raw)
			}
			continue
		}

		if i+1 < len(raw) && raw[i+1] == '/' {
			j := strings.IndexByte(raw[i+2:], '>')
			if j < 0 {
				break
			}
			name := strings.ToLower(strings.TrimSpace(raw[i+2 : i+2+j]))
			if k := strings.IndexAny(name, " \t\r\n/"); k >= 0 {
				name = name[:k]
			}
			if blockElements[name] {
				flush()
			}
			for k := len(stack) - 1; k >= 0; k-- {
				if stack[k].Tag == name {
					stack = stack[:k]
					break
				}
			}
			i += 2 + j + 1
			continue
		}

		tag, attrs, selfClosing, end, ok := parseStartTag(raw, i)
		if !ok {
			add("<", isHidden(), i)
			i++
			continue
		}
		name := strings.ToLower(tag)
		if blockElements[name] || skipContainers[name] {
			flush()
		}
		if skipContainers[name] {
			if closeEnd := indexClosingTag(raw, end, name); closeEnd >= 0 {
				i = closeEnd
			} else {
				i = len(raw)
			}
			continue
		}

		hidden := hiddenContainers[name]
		for _, a := range attrs {
			switch a.Name {
			case "hidden":
				hidden = true
			case "aria-hidden":
				if strings.EqualFold(strings.TrimSpace(a.Value), "true") {
					hidden = true
				}
			case "style":
				if styleHides(a.Value) {
					hidden = true
				}
			case "alt", "aria-label", "title":
				// Text that a visual reader may not see but a parser reads.
				addHidden(a.Value, i)
			}
		}
		if !selfClosing && !voidElements[name] {
			stack = append(stack, stackEntry{Tag: name, Hidden: hidden})
		}
		i = end
	}
	flush()
	return segs
}

func parseStartTag(raw string, start int) (tag string, attrs []htmlAttr, selfClosing bool, end int, ok bool) {
	i := start + 1
	for i < len(raw) && !isHTMLSpace(raw[i]) && raw[i] != '>' && raw[i] != '/' {
		i++
	}
	if i == start+1 {
		return "", nil, false, start, false
	}
	tag = raw[start+1 : i]
	for i < len(raw) {
		for i < len(raw) && isHTMLSpace(raw[i]) {
			i++
		}
		if i >= len(raw) {
			break
		}
		if raw[i] == '>' {
			return tag, attrs, selfClosing, i + 1, true
		}
		if raw[i] == '/' {
			if i+1 < len(raw) && raw[i+1] == '>' {
				return tag, attrs, true, i + 2, true
			}
			i++
			continue
		}
		aStart := i
		for i < len(raw) && !isHTMLSpace(raw[i]) && raw[i] != '=' && raw[i] != '>' && raw[i] != '/' {
			i++
		}
		aName := strings.ToLower(raw[aStart:i])
		for i < len(raw) && isHTMLSpace(raw[i]) {
			i++
		}
		val := ""
		if i < len(raw) && raw[i] == '=' {
			i++
			for i < len(raw) && isHTMLSpace(raw[i]) {
				i++
			}
			if i < len(raw) && (raw[i] == '"' || raw[i] == '\'') {
				quote := raw[i]
				i++
				vStart := i
				for i < len(raw) && raw[i] != quote {
					i++
				}
				val = raw[vStart:i]
				if i < len(raw) {
					i++
				}
			} else {
				vStart := i
				for i < len(raw) && !isHTMLSpace(raw[i]) && raw[i] != '>' {
					i++
				}
				val = raw[vStart:i]
			}
		}
		if aName != "" {
			attrs = append(attrs, htmlAttr{Name: aName, Value: html.UnescapeString(val)})
		}
	}
	return tag, attrs, selfClosing, len(raw), true
}

func indexClosingTag(raw string, from int, name string) int {
	needle := "</" + strings.ToLower(name)
	lower := strings.ToLower(raw)
	offset := from
	for {
		idx := strings.Index(lower[offset:], needle)
		if idx < 0 {
			return -1
		}
		idx += offset
		after := idx + len(needle)
		if after < len(lower) && (lower[after] == '>' || isHTMLSpace(lower[after])) {
			if gt := strings.IndexByte(lower[after:], '>'); gt >= 0 {
				return after + gt + 1
			}
			return -1
		}
		offset = after
	}
}

func isHTMLSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f'
}

// styleHides reports whether an inline style conceals its content.
// A zero height or width alone is common in layout and does not hide text;
// it is concealed only together with overflow hidden or clip.
func styleHides(style string) bool {
	zeroBox := false
	overflowHidden := false
	for _, decl := range strings.Split(style, ";") {
		parts := strings.SplitN(decl, ":", 2)
		if len(parts) != 2 {
			continue
		}
		prop := strings.ToLower(strings.TrimSpace(parts[0]))
		val := strings.ToLower(strings.TrimSpace(parts[1]))
		val = strings.TrimSpace(strings.TrimSuffix(val, "!important"))
		switch prop {
		case "display":
			if val == "none" {
				return true
			}
		case "visibility":
			if val == "hidden" || val == "collapse" {
				return true
			}
		case "opacity":
			if f, err := strconv.ParseFloat(val, 64); err == nil && f <= 0.01 {
				return true
			}
		case "font-size":
			if px, ok := cssLength(val); ok && px <= 1 {
				return true
			}
		case "mso-hide":
			if val == "all" {
				return true
			}
		case "max-height", "max-width":
			if px, ok := cssLength(val); ok && px == 0 {
				return true
			}
		case "height", "width":
			if px, ok := cssLength(val); ok && px == 0 {
				zeroBox = true
			}
		case "overflow", "overflow-x", "overflow-y":
			if val == "hidden" || val == "clip" {
				overflowHidden = true
			}
		case "text-indent", "margin-left", "top", "left":
			if px, ok := cssLength(val); ok && px <= -100 {
				return true
			}
		case "clip":
			if strings.HasPrefix(strings.ReplaceAll(val, " ", ""), "rect(0") {
				return true
			}
		case "clip-path":
			if strings.Contains(val, "inset(100") || strings.Contains(val, "inset(50") || strings.Contains(val, "circle(0") {
				return true
			}
		case "color":
			if val == "transparent" ||
				(strings.HasPrefix(val, "rgba(") && strings.HasSuffix(strings.ReplaceAll(val, " ", ""), ",0)")) {
				return true
			}
		}
	}
	return zeroBox && overflowHidden
}

func cssLength(val string) (float64, bool) {
	val = strings.TrimSpace(val)
	i := 0
	for i < len(val) && ((val[i] >= '0' && val[i] <= '9') || val[i] == '.' || val[i] == '-' || val[i] == '+') {
		i++
	}
	if i == 0 {
		return 0, false
	}
	num, err := strconv.ParseFloat(val[:i], 64)
	if err != nil {
		return 0, false
	}
	unit := strings.TrimSpace(val[i:])
	switch unit {
	case "", "px":
		return num, true
	case "%":
		if num == 0 {
			return 0, true
		}
		return 0, false
	case "pt":
		return num * 1.333, true
	case "em", "rem":
		return num * 16, true
	default:
		return 0, false
	}
}
