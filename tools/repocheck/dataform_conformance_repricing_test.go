// Copyright 2026 Google LLC
// SPDX-License-Identifier: Apache-2.0

package repocheck // import "github.com/GoogleCloudPlatform/BQ-OTEL-Exporter/tools/repocheck"

import (
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

var (
	dfxRepricingHeadingRE = regexp.MustCompile(`\*\*Editing\s+historical\s+pricing\s+rows\.\*\*`)
	dfxInlineCodeRE       = regexp.MustCompile("`([^`]+)`")
	dfxRunTimestampUTCRE  = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$`)
)

func dfxNormalizeEOL(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

type dfxContainerKind uint8

const (
	dfxContainerBlockquote dfxContainerKind = iota
	dfxContainerListItem
)

type dfxContainer struct {
	kind       dfxContainerKind
	indent     int
	hasContent bool
}

type dfxLineCursor struct {
	s       string
	col     int
	pending int
}

func (c dfxLineCursor) isBlank() bool {
	for i := 0; i < len(c.s); i++ {
		if c.s[i] != ' ' && c.s[i] != '\t' {
			return false
		}
	}
	return true
}

func (c dfxLineCursor) leadingCols() int {
	cols := c.pending
	col := c.col + c.pending
	for i := 0; i < len(c.s); i++ {
		switch c.s[i] {
		case ' ':
			cols++
			col++
		case '\t':
			step := 4 - (col % 4)
			cols += step
			col += step
		default:
			return cols
		}
	}
	return cols
}

func (c dfxLineCursor) tryConsumeCols(n int) (dfxLineCursor, bool) {
	if n == 0 {
		return c, true
	}
	rem := n
	if c.pending > 0 {
		if c.pending >= rem {
			c.pending -= rem
			c.col += rem
			return c, true
		}
		rem -= c.pending
		c.col += c.pending
		c.pending = 0
	}
	i := 0
	for i < len(c.s) && rem > 0 {
		switch c.s[i] {
		case ' ':
			rem--
			c.col++
			i++
		case '\t':
			step := 4 - (c.col % 4)
			if step <= rem {
				rem -= step
				c.col += step
				i++
			} else {
				c.col += rem
				c.pending = step - rem
				rem = 0
				i++
			}
		default:
			return c, false
		}
	}
	c.s = c.s[i:]
	return c, rem == 0
}

func (c dfxLineCursor) text() string {
	if c.pending == 0 {
		return c.s
	}
	return strings.Repeat(" ", c.pending) + c.s
}

func dfxIsThematicBreak(c dfxLineCursor) bool {
	lead := c.leadingCols()
	if lead > 3 {
		return false
	}
	next, ok := c.tryConsumeCols(lead)
	if !ok || len(next.s) < 3 {
		return false
	}
	ch := next.s[0]
	if ch != '*' && ch != '-' && ch != '_' {
		return false
	}
	count := 0
	for i := 0; i < len(next.s); i++ {
		switch next.s[i] {
		case ch:
			count++
		case ' ', '\t':
		default:
			return false
		}
	}
	return count >= 3
}

func dfxMatchBlockquote(c dfxLineCursor) (dfxLineCursor, bool) {
	lead := c.leadingCols()
	if lead > 3 {
		return c, false
	}
	next, ok := c.tryConsumeCols(lead)
	if !ok || len(next.s) == 0 || next.s[0] != '>' {
		return c, false
	}
	next.s = next.s[1:]
	next.col++
	if next.leadingCols() > 0 {
		next, _ = next.tryConsumeCols(1)
	}
	return next, true
}

// dfxParseListMarker parses a CommonMark list marker and returns the required
// continuation indent C = leadSpaces + markerWidth + postSpaces (capped to +1
// when blank or >= 5 spaces follow the marker), along with the cursor after it.
// When inParagraph is true, only non-empty bullets or ordered marker 1 qualify.
func dfxParseListMarker(c dfxLineCursor, inParagraph bool) (int, dfxLineCursor, bool) {
	lead := c.leadingCols()
	if lead > 3 {
		return 0, c, false
	}
	afterLead, ok := c.tryConsumeCols(lead)
	if !ok || len(afterLead.s) == 0 {
		return 0, c, false
	}
	markerLen := 0
	canInterrupt := true
	switch afterLead.s[0] {
	case '-', '*', '+':
		if dfxIsThematicBreak(c) {
			return 0, c, false
		}
		markerLen = 1
	default:
		d := 0
		for d < len(afterLead.s) && d < 9 && afterLead.s[d] >= '0' && afterLead.s[d] <= '9' {
			d++
		}
		if d == 0 || d >= len(afterLead.s) || (afterLead.s[d] != '.' && afterLead.s[d] != ')') {
			return 0, c, false
		}
		n, err := strconv.Atoi(afterLead.s[:d])
		canInterrupt = err == nil && n == 1
		markerLen = d + 1
	}
	afterMarker := afterLead
	afterMarker.s = afterLead.s[markerLen:]
	afterMarker.col += markerLen
	if len(afterMarker.s) > 0 && afterMarker.s[0] != ' ' && afterMarker.s[0] != '\t' {
		return 0, c, false
	}
	if inParagraph && (!canInterrupt || afterMarker.isBlank()) {
		return 0, c, false
	}
	post := afterMarker.leadingCols()
	if afterMarker.isBlank() {
		next, _ := afterMarker.tryConsumeCols(post)
		return lead + markerLen + 1, next, true
	}
	if post >= 5 {
		next, _ := afterMarker.tryConsumeCols(1)
		return lead + markerLen + 1, next, true
	}
	next, _ := afterMarker.tryConsumeCols(post)
	return lead + markerLen + post, next, true
}

func dfxParseFenceOpener(trimmed string) (byte, int, string, bool) {
	if len(trimmed) < 3 {
		return 0, 0, "", false
	}
	ch := trimmed[0]
	if ch != '`' && ch != '~' {
		return 0, 0, "", false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == ch {
		n++
	}
	if n < 3 {
		return 0, 0, "", false
	}
	rest := strings.TrimSpace(trimmed[n:])
	if ch == '`' && strings.Contains(rest, "`") {
		return 0, 0, "", false
	}
	return ch, n, rest, true
}

func dfxIsFenceCloser(trimmed string, fenceChar byte, fenceLen int) bool {
	if fenceLen == 0 || len(trimmed) < fenceLen || trimmed[0] != fenceChar {
		return false
	}
	n := 0
	for n < len(trimmed) && trimmed[n] == fenceChar {
		n++
	}
	return n >= fenceLen && strings.TrimSpace(trimmed[n:]) == ""
}

func dfxIsATXHeading(trimmed string) bool {
	n := 0
	for n < len(trimmed) && trimmed[n] == '#' {
		n++
	}
	if n < 1 || n > 6 {
		return false
	}
	return n == len(trimmed) || trimmed[n] == ' ' || trimmed[n] == '\t'
}

func dfxIsATXHeadingCursor(c dfxLineCursor) bool {
	lead := c.leadingCols()
	if lead > 3 {
		return false
	}
	next, ok := c.tryConsumeCols(lead)
	if !ok || len(next.s) == 0 {
		return false
	}
	return dfxIsATXHeading(next.s)
}

func dfxIsSetextUnderline(trimmed string) bool {
	if len(trimmed) == 0 || (trimmed[0] != '=' && trimmed[0] != '-') {
		return false
	}
	ch := trimmed[0]
	i := 0
	for i < len(trimmed) && trimmed[i] == ch {
		i++
	}
	for i < len(trimmed) {
		if trimmed[i] != ' ' && trimmed[i] != '\t' {
			return false
		}
		i++
	}
	return true
}

var dfxHTMLType6Tags = map[string]bool{
	"address": true, "article": true, "aside": true, "base": true,
	"basefont": true, "blockquote": true, "body": true, "caption": true,
	"center": true, "col": true, "colgroup": true, "dd": true,
	"details": true, "dialog": true, "dir": true, "div": true,
	"dl": true, "dt": true, "fieldset": true, "figcaption": true,
	"figure": true, "footer": true, "form": true, "frame": true,
	"frameset": true, "h1": true, "h2": true, "h3": true,
	"h4": true, "h5": true, "h6": true, "head": true,
	"header": true, "hr": true, "html": true, "iframe": true,
	"legend": true, "li": true, "link": true, "main": true,
	"menu": true, "menuitem": true, "nav": true, "noframes": true,
	"ol": true, "optgroup": true, "option": true, "p": true,
	"param": true, "search": true, "section": true, "summary": true,
	"table": true, "tbody": true, "td": true, "tfoot": true,
	"th": true, "thead": true, "title": true, "tr": true,
	"track": true, "ul": true,
}

func dfxIsASCIILetter(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func dfxIsHTMLTagNameChar(b byte) bool {
	return dfxIsASCIILetter(b) || (b >= '0' && b <= '9') || b == '-'
}

func dfxIsHTMLAttrNameStart(b byte) bool {
	return dfxIsASCIILetter(b) || b == '_' || b == ':'
}

func dfxIsHTMLAttrNameChar(b byte) bool {
	return dfxIsHTMLAttrNameStart(b) || (b >= '0' && b <= '9') || b == '.' || b == '-'
}

func dfxIsHTMLRawTag(tag string) bool {
	return tag == "pre" || tag == "script" || tag == "style" || tag == "textarea"
}

func dfxIsOnlySpacesTabs(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != ' ' && s[i] != '\t' {
			return false
		}
	}
	return true
}

func dfxSkipSpacesTabs(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

func dfxIsType7HTMLTag(s string) bool {
	if len(s) < 3 || s[0] != '<' {
		return false
	}
	if s[1] == '/' {
		if !dfxIsASCIILetter(s[2]) {
			return false
		}
		i := 3
		for i < len(s) && dfxIsHTMLTagNameChar(s[i]) {
			i++
		}
		i = dfxSkipSpacesTabs(s, i)
		return i < len(s) && s[i] == '>' && dfxIsOnlySpacesTabs(s[i+1:])
	}
	if !dfxIsASCIILetter(s[1]) {
		return false
	}
	i := 2
	for i < len(s) && dfxIsHTMLTagNameChar(s[i]) {
		i++
	}
	if dfxIsHTMLRawTag(strings.ToLower(s[1:i])) {
		return false
	}
	for {
		j := dfxSkipSpacesTabs(s, i)
		if j < len(s) && s[j] == '>' {
			return dfxIsOnlySpacesTabs(s[j+1:])
		}
		if j+1 < len(s) && s[j] == '/' && s[j+1] == '>' {
			return dfxIsOnlySpacesTabs(s[j+2:])
		}
		if j == i || j >= len(s) || !dfxIsHTMLAttrNameStart(s[j]) {
			return false
		}
		i = j + 1
		for i < len(s) && dfxIsHTMLAttrNameChar(s[i]) {
			i++
		}
		k := dfxSkipSpacesTabs(s, i)
		if k >= len(s) || s[k] != '=' {
			continue
		}
		i = dfxSkipSpacesTabs(s, k+1)
		if i >= len(s) {
			return false
		}
		if s[i] == '\'' || s[i] == '"' {
			q := s[i]
			i++
			for i < len(s) && s[i] != q {
				i++
			}
			if i >= len(s) {
				return false
			}
			i++
			continue
		}
		start := i
		for i < len(s) && !strings.ContainsRune(" \t\"'=<>`", rune(s[i])) {
			i++
		}
		if i == start {
			return false
		}
	}
}

// dfxHTMLBlockStart returns the CommonMark 0.31.2 section 4.6 type (1-7) of
// the HTML block that a line starts, or 0 when it starts none. The line must
// already be stripped of container prefixes and of its 0..3 columns of
// indentation. Type 7 cannot interrupt a paragraph, so it is reported only when
// interrupting is false.
func dfxHTMLBlockStart(s string, interrupting bool) int {
	if len(s) < 2 || s[0] != '<' {
		return 0
	}
	switch {
	case strings.HasPrefix(s, "<!--"):
		return 2
	case strings.HasPrefix(s, "<?"):
		return 3
	case strings.HasPrefix(s, "<![CDATA["):
		return 5
	case s[1] == '!' && len(s) >= 3 && dfxIsASCIILetter(s[2]):
		return 4
	}
	start := 1
	isClose := false
	if s[1] == '/' {
		isClose = true
		start = 2
	}
	if start < len(s) && dfxIsASCIILetter(s[start]) {
		end := start + 1
		for end < len(s) && (dfxIsASCIILetter(s[end]) || (s[end] >= '0' && s[end] <= '9')) {
			end++
		}
		tag := strings.ToLower(s[start:end])
		tail := s[end:]
		isEndOrWS := tail == "" || tail[0] == ' ' || tail[0] == '\t' || tail[0] == '>'
		if !isClose && dfxIsHTMLRawTag(tag) && isEndOrWS {
			return 1
		}
		if dfxHTMLType6Tags[tag] && (isEndOrWS || strings.HasPrefix(tail, "/>")) {
			return 6
		}
	}
	if !interrupting && dfxIsType7HTMLTag(s) {
		return 7
	}
	return 0
}

// dfxHTMLBlockEndMarkers holds the end markers of HTML block types 2-5:
// comments, processing instructions, declarations, and CDATA sections.
var dfxHTMLBlockEndMarkers = [...]string{2: "-->", 3: "?>", 4: ">", 5: "]]>"}

// dfxHTMLBlockEnds reports whether a line of an open HTML block of the given
// type meets its CommonMark end condition. Types 1-5 end on the line that holds
// their end marker, which may be the start line itself (the marker may overlap
// the start marker, so `<!-->` closes at once); types 6 and 7 end only at a
// blank line, which the caller handles.
func dfxHTMLBlockEnds(kind int, line string) bool {
	switch kind {
	case 1:
		lower := strings.ToLower(line)
		for _, end := range []string{"</pre>", "</script>", "</style>", "</textarea>"} {
			if strings.Contains(lower, end) {
				return true
			}
		}
		return false
	case 2, 3, 4, 5:
		return strings.Contains(line, dfxHTMLBlockEndMarkers[kind])
	}
	return false
}

// dfxHTMLBlockTail returns the text after the first end marker on the closing
// line of an HTML block of type 2-5. The browser renders that text although
// the rest of the block does not render. Type 1 blocks render as a whole, so
// they have no separate tail.
func dfxHTMLBlockTail(kind int, line string) string {
	if kind < 2 || kind > 5 {
		return ""
	}
	marker := dfxHTMLBlockEndMarkers[kind]
	i := strings.Index(line, marker)
	if i < 0 {
		return ""
	}
	return strings.TrimSpace(line[i+len(marker):])
}

// dfxOpensOrContinuesParagraph reports whether a non-blank prose line starts
// or continues a paragraph (excluding ATX headings, thematic breaks, and active
// setext underlines). Fence openers, HTML block starts, and indented code never
// get here: dfxBlockParser.step routes them to their own events first.
func dfxOpensOrContinuesParagraph(c dfxLineCursor, wasInParagraph bool) bool {
	lead := c.leadingCols()
	if lead > 3 {
		return wasInParagraph
	}
	afterLead, ok := c.tryConsumeCols(lead)
	if !ok || len(afterLead.s) == 0 {
		return false
	}
	if dfxIsATXHeading(afterLead.s) || dfxIsThematicBreak(c) {
		return false
	}
	return !wasInParagraph || !dfxIsSetextUnderline(afterLead.s)
}

func dfxCanLazyContinue(c dfxLineCursor) bool {
	lead := c.leadingCols()
	if lead > 3 {
		return true
	}
	afterLead, ok := c.tryConsumeCols(lead)
	if !ok || len(afterLead.s) == 0 {
		return false
	}
	if dfxIsATXHeading(afterLead.s) {
		return false
	}
	if _, _, _, ok := dfxParseFenceOpener(afterLead.s); ok {
		return false
	}
	if _, ok := dfxMatchBlockquote(c); ok {
		return false
	}
	if _, _, ok := dfxParseListMarker(c, false); ok {
		return false
	}
	if dfxHTMLBlockStart(afterLead.s, true) != 0 {
		return false
	}
	return !dfxIsThematicBreak(c)
}

type dfxBlockEventKind uint8

const (
	dfxEventBlank dfxBlockEventKind = iota
	dfxEventFenceOpen
	dfxEventFenceLine
	dfxEventFenceClose
	dfxEventProse
	dfxEventIndentedCode
	dfxEventHTML
)

type dfxBlockStep struct {
	kind           dfxBlockEventKind
	containerDepth int
	prevBlank      bool
	text           string
	fenceLang      string
	htmlKind       int
	// htmlStart marks the first line of an HTML block. htmlTail is the text
	// after the end marker on the closing line of a type 2-5 block.
	htmlStart   bool
	htmlTail    string
	closedFence bool
	// closedContainers and openedContainers report that the line closed or
	// opened a blockquote or list item, so it cannot continue a leaf block
	// of an earlier line.
	closedContainers bool
	openedContainers bool
	// continuesParagraph marks a prose line that continues the paragraph of
	// the line before it, including a lazy continuation line.
	continuesParagraph bool
}

// dfxBlockParser tracks stacked CommonMark containers (blockquotes and list
// items) alongside the leaf blocks that change how later lines are read
// (fenced code, HTML blocks, indented code, and paragraphs) so section
// extraction and statement extraction share identical container-prefix and
// continuation semantics. htmlKind is the type (1-7) of the open HTML block, or
// 0; that block always belongs to the innermost container, because no container
// can open inside it.
type dfxBlockParser struct {
	containers  []dfxContainer
	inFence     bool
	fenceChar   byte
	fenceLen    int
	fenceDepth  int
	htmlKind    int
	inParagraph bool
	prevBlank   bool
	// closedOnLine and openedOnLine record container changes on the line
	// being read; step copies them into its result.
	closedOnLine bool
	openedOnLine bool
}

func (p *dfxBlockParser) closeFence() {
	p.inFence = false
	p.fenceChar = 0
	p.fenceLen = 0
	p.fenceDepth = 0
}

func (p *dfxBlockParser) matchContainers(cur dfxLineCursor) (int, dfxLineCursor) {
	matched := 0
	for matched < len(p.containers) {
		c := &p.containers[matched]
		if c.kind == dfxContainerBlockquote {
			next, ok := dfxMatchBlockquote(cur)
			if !ok {
				break
			}
			cur = next
			matched++
			continue
		}
		if cur.isBlank() {
			// Empty list items close on the first blank line.
			if !c.hasContent {
				break
			}
			matched++
			continue
		}
		next, ok := cur.tryConsumeCols(c.indent)
		if !ok {
			break
		}
		c.hasContent = true
		cur = next
		matched++
	}
	return matched, cur
}

func (p *dfxBlockParser) openContainers(cur dfxLineCursor) dfxLineCursor {
	for {
		if next, ok := dfxMatchBlockquote(cur); ok {
			p.containers = append(p.containers, dfxContainer{kind: dfxContainerBlockquote})
			p.inParagraph = false
			p.openedOnLine = true
			cur = next
			continue
		}
		if indent, next, ok := dfxParseListMarker(cur, p.inParagraph); ok {
			p.containers = append(p.containers, dfxContainer{
				kind:       dfxContainerListItem,
				indent:     indent,
				hasContent: !next.isBlank(),
			})
			p.inParagraph = false
			p.openedOnLine = true
			cur = next
			continue
		}
		break
	}
	return cur
}

func (p *dfxBlockParser) blankStep(prevBlank, closedFence bool) dfxBlockStep {
	p.inParagraph = false
	p.prevBlank = true
	return dfxBlockStep{
		kind:           dfxEventBlank,
		containerDepth: len(p.containers),
		prevBlank:      prevBlank,
		closedFence:    closedFence,
	}
}

func (p *dfxBlockParser) stepFenceLine(cur dfxLineCursor, prevBlank, closedFence bool) dfxBlockStep {
	p.inParagraph = false
	// A blank fence line is still the blank line before whatever follows when
	// a dedent closes the fence implicitly.
	p.prevBlank = cur.isBlank()
	if lead := cur.leadingCols(); lead <= 3 {
		afterLead, _ := cur.tryConsumeCols(lead)
		if dfxIsFenceCloser(afterLead.s, p.fenceChar, p.fenceLen) {
			p.closeFence()
			return dfxBlockStep{
				kind:           dfxEventFenceClose,
				containerDepth: len(p.containers),
				prevBlank:      prevBlank,
				closedFence:    closedFence,
			}
		}
	}
	return dfxBlockStep{
		kind:           dfxEventFenceLine,
		containerDepth: len(p.containers),
		prevBlank:      prevBlank,
		text:           strings.TrimLeft(cur.text(), " \t"),
		closedFence:    closedFence,
	}
}

// stepHTMLLine adds a line to the open HTML block and closes the block when
// the line meets the end condition of its type, keeping the rendered text
// after the end marker of a type 2-5 block.
func (p *dfxBlockParser) stepHTMLLine(cur dfxLineCursor, prevBlank, closedFence bool) dfxBlockStep {
	kind := p.htmlKind
	text := cur.text()
	p.inParagraph = false
	p.prevBlank = cur.isBlank()
	tail := ""
	if dfxHTMLBlockEnds(kind, text) {
		p.htmlKind = 0
		tail = dfxHTMLBlockTail(kind, text)
	}
	return dfxBlockStep{
		kind:           dfxEventHTML,
		containerDepth: len(p.containers),
		prevBlank:      prevBlank,
		text:           text,
		htmlKind:       kind,
		htmlTail:       tail,
		closedFence:    closedFence,
	}
}

// step reads one line and returns its event, including whether the line
// closed or opened containers.
func (p *dfxBlockParser) step(rawLine string) dfxBlockStep {
	p.closedOnLine, p.openedOnLine = false, false
	s := p.readLine(rawLine)
	s.closedContainers, s.openedContainers = p.closedOnLine, p.openedOnLine
	return s
}

func (p *dfxBlockParser) readLine(rawLine string) dfxBlockStep {
	prevBlank := p.prevBlank
	matched, cur := p.matchContainers(dfxLineCursor{s: rawLine})

	closedFence := false
	if matched < len(p.containers) {
		if !cur.isBlank() && !p.inFence && p.inParagraph && dfxCanLazyContinue(cur) {
			p.prevBlank = false
			return dfxBlockStep{
				kind:               dfxEventProse,
				containerDepth:     len(p.containers),
				prevBlank:          prevBlank,
				text:               cur.text(),
				continuesParagraph: true,
			}
		}
		p.containers = p.containers[:matched]
		p.closedOnLine = true
		p.inParagraph = false
		if p.inFence && p.fenceDepth > matched {
			p.closeFence()
			closedFence = true
		}
		// An open HTML block belongs to the innermost container, so closing
		// any container ends it.
		p.htmlKind = 0
		if cur.isBlank() {
			return p.blankStep(prevBlank, closedFence)
		}
	}

	if p.inFence {
		return p.stepFenceLine(cur, prevBlank, closedFence)
	}
	if p.htmlKind != 0 {
		// Types 6 and 7 end at a blank line, which is then an ordinary blank;
		// types 1-5 keep blank lines as content.
		if p.htmlKind >= 6 && cur.isBlank() {
			p.htmlKind = 0
			return p.blankStep(prevBlank, closedFence)
		}
		return p.stepHTMLLine(cur, prevBlank, closedFence)
	}
	if cur.isBlank() {
		return p.blankStep(prevBlank, closedFence)
	}

	cur = p.openContainers(cur)
	if cur.isBlank() {
		return p.blankStep(prevBlank, closedFence)
	}

	// Fence openers and HTML block starts allow at most three columns of
	// indentation. Four or more columns continue an open paragraph or else
	// start an indented code line.
	if lead := cur.leadingCols(); lead > 3 {
		if !p.inParagraph {
			code, _ := cur.tryConsumeCols(4)
			p.prevBlank = false
			return dfxBlockStep{
				kind:           dfxEventIndentedCode,
				containerDepth: len(p.containers),
				prevBlank:      prevBlank,
				text:           code.text(),
				closedFence:    closedFence,
			}
		}
	} else {
		afterLead, _ := cur.tryConsumeCols(lead)
		if ch, n, rest, ok := dfxParseFenceOpener(afterLead.s); ok {
			p.inFence = true
			p.fenceChar = ch
			p.fenceLen = n
			p.fenceDepth = len(p.containers)
			p.inParagraph = false
			p.prevBlank = false
			lang := ""
			if fields := strings.Fields(rest); len(fields) > 0 {
				lang = fields[0]
			}
			return dfxBlockStep{
				kind:           dfxEventFenceOpen,
				containerDepth: len(p.containers),
				prevBlank:      prevBlank,
				fenceLang:      lang,
				closedFence:    closedFence,
			}
		}
		if kind := dfxHTMLBlockStart(afterLead.s, p.inParagraph); kind != 0 {
			p.htmlKind = kind
			s := p.stepHTMLLine(cur, prevBlank, closedFence)
			s.htmlStart = true
			return s
		}
	}

	wasInParagraph := p.inParagraph
	p.inParagraph = dfxOpensOrContinuesParagraph(cur, wasInParagraph)
	p.prevBlank = false
	return dfxBlockStep{
		kind:               dfxEventProse,
		containerDepth:     len(p.containers),
		prevBlank:          prevBlank,
		text:               cur.text(),
		closedFence:        closedFence,
		continuesParagraph: wasInParagraph && p.inParagraph,
	}
}

// dfxRepricingHeadingLine reports whether a top-level un-fenced line ends the
// repricing section: an ATX heading (0..3 leading spaces) or a column-0 bold
// heading after a blank line.
func dfxRepricingHeadingLine(raw string, prevBlank bool) bool {
	if prevBlank && strings.HasPrefix(raw, "**") {
		return true
	}
	return dfxIsATXHeadingCursor(dfxLineCursor{s: raw})
}

type dfxWalkedLine struct {
	step    dfxBlockStep
	visible string
}

// dfxFindClosingBackticks finds the matching closing backtick run of length n
// starting from open (right after the opening run). Returns closeEnd and true
// when found, or 0 and false when the opening backtick run is unmatched.
func dfxFindClosingBackticks(text string, open, n int) (int, bool) {
	for j := open; j < len(text); {
		if text[j] != '`' {
			j++
			continue
		}
		k := j
		for k < len(text) && text[k] == '`' {
			k++
		}
		if k-j == n {
			return k, true
		}
		j = k
	}
	return 0, false
}

func dfxAppendRemoved(b *strings.Builder, s string, maskWithSpaces bool) {
	if maskWithSpaces {
		for i := 0; i < len(s); i++ {
			if s[i] == '\n' {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
		}
		return
	}
	hasNL := false
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			b.WriteByte('\n')
			hasNL = true
		}
	}
	if !hasNL {
		b.WriteByte(' ')
	}
}

// dfxStripInlineComments strips HTML comments (`<!-- ... -->`) outside
// matched CommonMark backtick code spans and backslash escapes. When
// allowUnclosedTail is true (Type 2-5 HTML tails or text after an open raw
// comment), an unclosed `<!--` strips to end-of-text and returns nextInComment
// = true; otherwise (mid-paragraph prose) an unclosed `<!--` is left literal
// so it never hides subsequent paragraphs.
func dfxStripInlineComments(text string, allowUnclosedTail, maskWithSpaces bool) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(text); {
		switch {
		case text[i] == '\\' && i+1 < len(text) && dfxIsASCIIPunct(text[i+1]):
			b.WriteString(text[i : i+2])
			i += 2
		case text[i] == '`':
			open := i
			for open < len(text) && text[open] == '`' {
				open++
			}
			if closeEnd, ok := dfxFindClosingBackticks(text, open, open-i); ok {
				b.WriteString(text[i:closeEnd])
				i = closeEnd
			} else {
				b.WriteString(text[i:open])
				i = open
			}
		case strings.HasPrefix(text[i:], "<!--"):
			if endIdx := strings.Index(text[i+2:], "-->"); endIdx >= 0 {
				closeEnd := i + 2 + endIdx + 3
				dfxAppendRemoved(&b, text[i:closeEnd], maskWithSpaces)
				i = closeEnd
				continue
			}
			if allowUnclosedTail {
				dfxAppendRemoved(&b, text[i:], maskWithSpaces)
				return b.String(), true
			}
			b.WriteString("<!--")
			i += 4
		default:
			b.WriteByte(text[i])
			i++
		}
	}
	return b.String(), false
}

// dfxStripTailLine processes one line when an open HTML comment from a prior
// Type 2-5 closing line may be active, returning the visible remainder and the
// updated open-comment state.
func dfxStripTailLine(line string, inComment, maskWithSpaces bool) (string, bool) {
	if !inComment {
		return dfxStripInlineComments(line, true, maskWithSpaces)
	}
	endIdx := strings.Index(line, "-->")
	if endIdx < 0 {
		var b strings.Builder
		dfxAppendRemoved(&b, line, maskWithSpaces)
		return b.String(), true
	}
	var b strings.Builder
	closeEnd := endIdx + 3
	dfxAppendRemoved(&b, line[:closeEnd], maskWithSpaces)
	rest, nextInComment := dfxStripInlineComments(line[closeEnd:], true, maskWithSpaces)
	b.WriteString(rest)
	return b.String(), nextInComment
}

// dfxStripRawHTMLCommentsLine strips HTML comments (`<!-- ... -->`, including
// `<!-->` and `<!--->`) from one line of a raw HTML block, returning the
// transformed line and the updated open-comment state.
func dfxStripRawHTMLCommentsLine(line string, inComment, maskWithSpaces bool) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(line); {
		if inComment {
			endIdx := strings.Index(line[i:], "-->")
			if endIdx < 0 {
				dfxAppendRemoved(&b, line[i:], maskWithSpaces)
				return b.String(), true
			}
			closeEnd := i + endIdx + 3
			dfxAppendRemoved(&b, line[i:closeEnd], maskWithSpaces)
			i = closeEnd
			inComment = false
			continue
		}
		startIdx := strings.Index(line[i:], "<!--")
		if startIdx < 0 {
			b.WriteString(line[i:])
			return b.String(), false
		}
		b.WriteString(line[i : i+startIdx])
		openAt := i + startIdx
		if endIdx := strings.Index(line[openAt+2:], "-->"); endIdx >= 0 {
			closeEnd := openAt + 2 + endIdx + 3
			dfxAppendRemoved(&b, line[openAt:closeEnd], maskWithSpaces)
			i = closeEnd
			continue
		}
		dfxAppendRemoved(&b, line[openAt:], maskWithSpaces)
		return b.String(), true
	}
	return b.String(), inComment
}

// dfxWalkComments is the single comment-state walker shared by heading lookup,
// section extraction, command scanning, and window-check text extraction.
//
//   - Comments opened in raw HTML (rendered Type 1/6/7 blocks or Type 2-5
//     closing tails) track multi-line comment state: tail-opened comments carry
//     across prose, Type 2 closes (`<!-- note -->`), fences, and raw HTML until
//     a closing `-->` or container close, while comments opened inside a
//     Type 1/6/7 HTML block stay scoped to that block.
//   - Comments in mid-paragraph prose strip only when `-->` closes within the
//     same CommonMark paragraph (`continuesParagraph == true`, outside matched
//     CommonMark code spans).
func dfxWalkComments(lines []string, initialInParagraph, maskWithSpaces, useRawLine bool) []dfxWalkedLine {
	parser := dfxBlockParser{inParagraph: initialInParagraph}
	steps := make([]dfxBlockStep, len(lines))
	for i, line := range lines {
		steps[i] = parser.step(line)
	}
	out := make([]dfxWalkedLine, len(lines))
	tailComment := false
	rawBlockComment := false
	for i := 0; i < len(lines); {
		step := steps[i]
		if step.closedContainers || step.openedContainers {
			tailComment = false
			rawBlockComment = false
		}
		lineText := step.text
		if useRawLine {
			lineText = lines[i]
		}
		switch step.kind {
		case dfxEventProse:
			if tailComment {
				vis, next := dfxStripTailLine(lineText, true, maskWithSpaces)
				out[i] = dfxWalkedLine{step: step, visible: vis}
				tailComment = next
				i++
				continue
			}
			rawBlockComment = false
			runEnd := i + 1
			for runEnd < len(lines) && steps[runEnd].kind == dfxEventProse && steps[runEnd].continuesParagraph && !steps[runEnd].closedContainers && !steps[runEnd].openedContainers {
				runEnd++
			}
			runTexts := make([]string, runEnd-i)
			for k := i; k < runEnd; k++ {
				if useRawLine {
					runTexts[k-i] = lines[k]
				} else {
					runTexts[k-i] = steps[k].text
				}
			}
			stripped, _ := dfxStripInlineComments(strings.Join(runTexts, "\n"), false, maskWithSpaces)
			split := strings.Split(stripped, "\n")
			for k := i; k < runEnd; k++ {
				vis := ""
				if k-i < len(split) {
					vis = split[k-i]
				}
				out[k] = dfxWalkedLine{step: steps[k], visible: vis}
			}
			i = runEnd
		case dfxEventHTML:
			if step.htmlKind >= 2 && step.htmlKind <= 5 {
				rawBlockComment = false
				if tailComment {
					vis, next := dfxStripTailLine(lineText, true, maskWithSpaces)
					out[i] = dfxWalkedLine{step: step, visible: vis}
					tailComment = next
					i++
					continue
				}
				if step.htmlTail == "" {
					out[i] = dfxWalkedLine{step: step}
					i++
					continue
				}
				tailSrc := step.htmlTail
				var prefix string
				if useRawLine {
					trimmedEnd := strings.TrimRight(lines[i], " \t")
					tailStart := max(len(trimmedEnd)-len(step.htmlTail), 0)
					tailSrc = trimmedEnd[tailStart:]
					prefix = strings.Repeat(" ", tailStart)
				}
				vis, next := dfxStripTailLine(tailSrc, false, maskWithSpaces)
				out[i] = dfxWalkedLine{step: step, visible: prefix + vis}
				tailComment = next
				i++
				continue
			}
			if step.htmlStart {
				rawBlockComment = false
			}
			inComment := tailComment || rawBlockComment
			vis, nextInComment := dfxStripRawHTMLCommentsLine(lineText, inComment, maskWithSpaces)
			if tailComment {
				tailComment = nextInComment
			} else {
				rawBlockComment = nextInComment
			}
			out[i] = dfxWalkedLine{step: step, visible: vis}
			i++
		case dfxEventBlank:
			rawBlockComment = false
			if tailComment {
				var b strings.Builder
				dfxAppendRemoved(&b, lineText, maskWithSpaces)
				out[i] = dfxWalkedLine{step: step, visible: b.String()}
			} else {
				out[i] = dfxWalkedLine{step: step}
			}
			i++
		default:
			// Fenced code and indented code: literal unless hidden by an open
			// tail HTML comment.
			rawBlockComment = false
			if tailComment {
				vis, next := dfxStripTailLine(lineText, true, maskWithSpaces)
				out[i] = dfxWalkedLine{step: step, visible: vis}
				tailComment = next
			} else {
				out[i] = dfxWalkedLine{step: step, visible: lineText}
			}
			i++
		}
	}
	return out
}

// dfxExtractRepricingSection extracts the **Editing historical pricing rows.**
// section up to the next top-level ATX heading or column-0 blank-line bold
// subheading. Matches inside code blocks or HTML comments (including comments
// inside raw HTML blocks and multi-comment lines) cannot start or end the
// section. Lines inside fenced code, indented code, HTML blocks, and active
// containers never end the section.
func dfxExtractRepricingSection(text string) (string, bool) {
	lines := strings.Split(dfxNormalizeEOL(text), "\n")
	visLines := dfxVisibleDocLinesForHeading(lines)
	loc := dfxRepricingHeadingRE.FindStringIndex(strings.Join(visLines, "\n"))
	if loc == nil {
		return "", false
	}
	startLine, colInLine := dfxLineColAtOffset(visLines, loc[0])
	secLines := make([]string, 0, len(lines)-startLine)
	secLines = append(secLines, lines[startLine][colInLine:])
	secLines = append(secLines, lines[startLine+1:]...)

	walked := dfxWalkComments(secLines, true, false, false)
	end := len(secLines)
	for i := 1; i < len(walked); i++ {
		w := walked[i]
		if w.step.kind == dfxEventProse && w.step.containerDepth == 0 && strings.TrimSpace(w.visible) != "" && dfxRepricingHeadingLine(w.step.text, w.step.prevBlank) {
			end = i
			break
		}
	}
	return strings.Join(secLines[:end], "\n"), true
}

// dfxLineColAtOffset maps a byte offset in strings.Join(lines, "\n") to the
// line index and column byte offset within that line.
func dfxLineColAtOffset(lines []string, offset int) (int, int) {
	pos := 0
	for i, line := range lines {
		if offset <= pos+len(line) {
			return i, offset - pos
		}
		pos += len(line) + 1
	}
	return len(lines) - 1, 0
}

// dfxVisibleDocLinesForHeading returns lines with the same line count as lines,
// masking out non-visible regions (code blocks, HTML block type 1, type 2-5
// bodies, and HTML comments inside prose/tails/type 6-7 HTML blocks) with
// spaces so byte offsets on visible lines match the original lines.
func dfxVisibleDocLinesForHeading(lines []string) []string {
	walked := dfxWalkComments(lines, false, true, true)
	out := make([]string, len(lines))
	for i, w := range walked {
		switch w.step.kind {
		case dfxEventProse:
			out[i] = w.visible
		case dfxEventHTML:
			if w.step.htmlKind != 1 {
				out[i] = w.visible
			}
		}
	}
	return out
}

func dfxIsShellEnvAssign(word string) bool {
	k, _, ok := strings.Cut(word, "=")
	if !ok || k == "" {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if !isLetter && (i == 0 || !isDigit) {
			return false
		}
	}
	return true
}

// dfxIsASCIIPunct reports whether b is an ASCII punctuation character, which
// a backslash escapes in CommonMark.
func dfxIsASCIIPunct(b byte) bool {
	return strings.IndexByte("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", b) >= 0
}

// dfxNormalizeCodeSpanStatements turns one prose/inline code span body into
// simple shell statements, joining soft-wrapped lines while respecting `#`
// comments. Trailing backslashes are kept literal because GFM does not join
// backslash continuations inside inline code spans.
func dfxNormalizeCodeSpanStatements(span string) []string {
	if strings.Contains(span, "\n") {
		// Preserve per-line comment boundaries in multi-line spans while
		// still joining soft-wrapped command lines that lack `#` comments.
		var kept []string
		for _, ln := range strings.Split(span, "\n") {
			t := strings.TrimSpace(ln)
			if t == "" || strings.HasPrefix(t, "#") {
				continue
			}
			kept = append(kept, t)
		}
		span = strings.Join(kept, " ")
	}
	return splitSimpleShellStatements(dashSquash(span))
}

func dfxIsHTMLCodeTag(tag string) bool {
	switch tag {
	case "code", "kbd", "samp", "tt":
		return true
	default:
		return false
	}
}

func dfxIsHTMLBreakTag(tag string) bool {
	return tag == "br" || dfxHTMLType6Tags[tag] || dfxIsHTMLRawTag(tag) || dfxIsHTMLCodeTag(tag)
}

// dfxMatchHTMLTag matches a single-line CommonMark-style HTML open or close tag
// starting at s[pos] == '<'. It rejects shell `<<` heredoc/herestring tokens.
func dfxMatchHTMLTag(s string, pos int) (end int, tag string, isClose bool, ok bool) {
	if pos+2 >= len(s) || s[pos] != '<' || (pos > 0 && s[pos-1] == '<') {
		return 0, "", false, false
	}
	if s[pos+1] == '/' {
		if !dfxIsASCIILetter(s[pos+2]) {
			return 0, "", false, false
		}
		i := pos + 3
		for i < len(s) && dfxIsHTMLTagNameChar(s[i]) {
			i++
		}
		name := strings.ToLower(s[pos+2 : i])
		i = dfxSkipSpacesTabs(s, i)
		if i < len(s) && s[i] == '>' {
			return i + 1, name, true, true
		}
		return 0, "", false, false
	}
	if !dfxIsASCIILetter(s[pos+1]) {
		return 0, "", false, false
	}
	i := pos + 2
	for i < len(s) && dfxIsHTMLTagNameChar(s[i]) {
		i++
	}
	name := strings.ToLower(s[pos+1 : i])
	for {
		j := dfxSkipSpacesTabs(s, i)
		if j < len(s) && s[j] == '>' {
			return j + 1, name, false, true
		}
		if j+1 < len(s) && s[j] == '/' && s[j+1] == '>' {
			return j + 2, name, false, true
		}
		if j == i || j >= len(s) || !dfxIsHTMLAttrNameStart(s[j]) {
			return 0, "", false, false
		}
		i = j + 1
		for i < len(s) && dfxIsHTMLAttrNameChar(s[i]) {
			i++
		}
		k := dfxSkipSpacesTabs(s, i)
		if k >= len(s) || s[k] != '=' {
			continue
		}
		i = dfxSkipSpacesTabs(s, k+1)
		if i >= len(s) {
			return 0, "", false, false
		}
		if s[i] == '\'' || s[i] == '"' {
			q := s[i]
			i++
			for i < len(s) && s[i] != q && s[i] != '\n' {
				i++
			}
			if i >= len(s) || s[i] != q {
				return 0, "", false, false
			}
			i++
			continue
		}
		start := i
		for i < len(s) && !strings.ContainsRune(" \t\n\"'=<>`", rune(s[i])) {
			i++
		}
		if i == start {
			return 0, "", false, false
		}
	}
}

// dfxStripHTMLTags removes HTML open/close tags from raw HTML text, turning
// block, break, and code-element tags into newlines so attached tags like
// `<pre>dataform ... </pre>` or `<code>dataform ...</code>` separate cleanly
// from adjacent text and from the command words themselves.
func dfxStripHTMLTags(s string, breakToSpace bool) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '<' {
			if end, tag, _, ok := dfxMatchHTMLTag(s, i); ok {
				if dfxIsHTMLBreakTag(tag) {
					if breakToSpace {
						b.WriteByte(' ')
					} else {
						b.WriteByte('\n')
					}
				}
				i = end
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// dfxEndsWithHTMLTagOrSpaces reports whether prefix is empty/spaces/tabs after
// stripping HTML tags, or ends with a valid HTML tag (such as
// `<summary>Legacy</summary>`) ignoring trailing spaces/tabs.
func dfxEndsWithHTMLTagOrSpaces(prefix string) bool {
	if dfxIsOnlySpacesTabs(dfxStripHTMLTags(prefix, true)) {
		return true
	}
	trimmed := strings.TrimRight(prefix, " \t")
	if trimmed == "" || trimmed[len(trimmed)-1] != '>' {
		return false
	}
	for i := len(trimmed) - 1; i >= 0; i-- {
		if trimmed[i] == '<' {
			end, _, _, ok := dfxMatchHTMLTag(trimmed, i)
			if ok && end == len(trimmed) {
				return true
			}
		}
	}
	return false
}

// dfxIsFencedSpanInHTML reports whether a backtick span [openStart, closeEnd)
// inside raw HTML text has the shape of a Markdown fenced code block (3+
// backticks opening and closing on their own lines or immediately adjacent to
// HTML tags such as `<summary>Legacy</summary>` or `</details>`, spanning at
// least one newline) and returns its info-string language and interior body.
func dfxIsFencedSpanInHTML(text string, openStart, openLen, contentStart, contentEnd, closeEnd int) (lang string, body string, ok bool) {
	if openLen < 3 {
		return "", "", false
	}
	content := text[contentStart:contentEnd]
	nl := strings.IndexByte(content, '\n')
	if nl < 0 {
		return "", "", false
	}
	lineStart := strings.LastIndexByte(text[:openStart], '\n') + 1
	if !dfxEndsWithHTMLTagOrSpaces(text[lineStart:openStart]) {
		return "", "", false
	}
	closeStart := closeEnd - openLen
	closeLineStart := strings.LastIndexByte(text[:closeStart], '\n') + 1
	if !dfxIsOnlySpacesTabs(text[closeLineStart:closeStart]) {
		return "", "", false
	}
	closeLineEnd := len(text)
	if idx := strings.IndexByte(text[closeEnd:], '\n'); idx >= 0 {
		closeLineEnd = closeEnd + idx
	}
	if !dfxIsOnlySpacesTabs(dfxStripHTMLTags(text[closeEnd:closeLineEnd], true)) {
		return "", "", false
	}
	if fields := strings.Fields(content[:nl]); len(fields) > 0 {
		lang = fields[0]
	}
	return lang, content[nl+1:], true
}

func dfxIsSkippedFenceLang(lang string) bool {
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "sql", "sqlx", "yaml", "yml", "json", "hcl", "terraform":
		return true
	default:
		return false
	}
}

// dfxRepricingStatements splits a Markdown section into CommonMark blocks in a
// single pass and returns shell statements from fenced code blocks, indented
// code, raw HTML blocks that render text (types 1, 6, and 7), and code spans,
// without double-counting fenced lines or commands inside raw HTML.
func dfxRepricingStatements(section string) []string {
	var stmts []string
	walked := dfxWalkComments(strings.Split(dfxNormalizeEOL(section), "\n"), false, false, false)

	inFence := false
	fenceLang := ""
	var fenceLines []string
	// rawLines holds the current indented code block, scanned like an unlabeled fence.
	var rawLines []string
	// htmlLines holds the current rendered raw HTML block (type 1, 6, or 7).
	var htmlLines []string
	htmlKind := 0
	// spanLines holds the current paragraph or heading.
	var spanLines []string

	scanShell := func(body []string) {
		for _, cmd := range logicalShellCommands(strings.Join(body, "\n")) {
			stmts = append(stmts, splitSimpleShellStatements(cmd)...)
		}
	}
	// scanBlockInline scans prose, Type 2-5 tails, or Type 6/7 raw HTML in a
	// single left-to-right pass: matched backtick spans take precedence when
	// opened first (handled as fences in Type 6/7 raw HTML when applicable, or as
	// inline code spans); paired `<pre>`/`<code>`/`<kbd>`/`<samp>`/`<tt>`
	// elements are scanned intact as shell commands without backtick splitting;
	// and when scanBareShell is true, remaining text has HTML tags stripped and
	// is scanned as shell commands.
	scanBlockInline := func(text string, respectBackslash, allowFence, scanBareShell bool) {
		var shellBuf strings.Builder
		for i := 0; i < len(text); {
			if respectBackslash && text[i] == '\\' && i+1 < len(text) && dfxIsASCIIPunct(text[i+1]) {
				if scanBareShell {
					shellBuf.WriteString(text[i : i+2])
				}
				i += 2
				continue
			}
			if text[i] == '`' {
				open := i
				for open < len(text) && text[open] == '`' {
					open++
				}
				if closeEnd, ok := dfxFindClosingBackticks(text, open, open-i); ok {
					if allowFence {
						if lang, body, isFence := dfxIsFencedSpanInHTML(text, i, open-i, open, closeEnd-(open-i), closeEnd); isFence {
							if !dfxIsSkippedFenceLang(lang) {
								scanShell([]string{body})
							}
							if scanBareShell {
								shellBuf.WriteByte('\n')
							}
							i = closeEnd
							continue
						}
					}
					stmts = append(stmts, dfxNormalizeCodeSpanStatements(text[open:closeEnd-(open-i)])...)
					if scanBareShell {
						shellBuf.WriteByte(' ')
					}
					i = closeEnd
					continue
				}
				if scanBareShell {
					shellBuf.WriteString(text[i:open])
				}
				i = open
				continue
			}
			if text[i] == '<' {
				if openEnd, tag, isClose, ok := dfxMatchHTMLTag(text, i); ok {
					if !isClose && (dfxIsHTMLCodeTag(tag) || tag == "pre") {
						j := openEnd
						closeStart, closeEnd := -1, -1
						for j < len(text) {
							if text[j] == '<' {
								if cEnd, cTag, cClose, cOK := dfxMatchHTMLTag(text, j); cOK && cClose && cTag == tag {
									closeStart, closeEnd = j, cEnd
									break
								}
							}
							j++
						}
						if closeStart >= 0 {
							scanShell([]string{dfxStripHTMLTags(text[openEnd:closeStart], false)})
							if scanBareShell {
								shellBuf.WriteByte('\n')
							}
							i = closeEnd
							continue
						}
					}
					if scanBareShell && dfxIsHTMLBreakTag(tag) {
						shellBuf.WriteByte('\n')
					}
					i = openEnd
					continue
				}
			}
			if scanBareShell {
				shellBuf.WriteByte(text[i])
			}
			i++
		}
		if scanBareShell {
			if rem := shellBuf.String(); strings.TrimSpace(rem) != "" {
				scanShell([]string{rem})
			}
		}
	}
	flushFence := func() {
		if !dfxIsSkippedFenceLang(fenceLang) {
			scanShell(fenceLines)
		}
		inFence = false
		fenceLang = ""
		fenceLines = nil
	}
	flushRaw := func() {
		if len(rawLines) > 0 {
			scanShell(rawLines)
		}
		rawLines = nil
	}
	flushHTML := func() {
		if len(htmlLines) > 0 {
			joined := strings.Join(htmlLines, "\n")
			if htmlKind == 1 {
				scanShell([]string{dfxStripHTMLTags(joined, false)})
			} else {
				scanBlockInline(joined, false, true, true)
			}
		}
		htmlLines = nil
		htmlKind = 0
	}
	flushSpans := func() {
		if len(spanLines) > 0 {
			scanBlockInline(strings.Join(spanLines, "\n"), true, false, false)
		}
		spanLines = nil
	}

	for _, w := range walked {
		step := w.step
		if step.closedFence && inFence {
			flushFence()
		}
		newContainers := step.closedContainers || step.openedContainers
		sameParagraph := step.kind == dfxEventProse && step.continuesParagraph
		if !sameParagraph {
			flushSpans()
		}
		rendersRaw := step.kind == dfxEventHTML && (step.htmlKind == 1 || step.htmlKind >= 6)
		if newContainers || (step.kind != dfxEventIndentedCode && step.kind != dfxEventBlank) {
			flushRaw()
		}
		if !rendersRaw || step.htmlStart {
			flushHTML()
		}
		switch {
		case step.kind == dfxEventIndentedCode:
			rawLines = append(rawLines, w.visible)
		case rendersRaw:
			htmlKind = step.htmlKind
			htmlLines = append(htmlLines, w.visible)
		case step.kind == dfxEventBlank && len(rawLines) > 0 && !newContainers:
			rawLines = append(rawLines, "")
		}
		switch step.kind {
		case dfxEventFenceOpen:
			inFence = true
			fenceLang = step.fenceLang
			fenceLines = nil
		case dfxEventFenceLine:
			fenceLines = append(fenceLines, w.visible)
		case dfxEventFenceClose:
			flushFence()
		case dfxEventProse:
			if strings.TrimSpace(w.visible) != "" {
				spanLines = append(spanLines, w.visible)
			}
		case dfxEventHTML:
			if step.htmlKind >= 2 && step.htmlKind <= 5 && strings.TrimSpace(w.visible) != "" {
				scanBlockInline(w.visible, true, false, true)
			}
		}
	}
	if inFence {
		flushFence()
	}
	flushRaw()
	flushHTML()
	flushSpans()
	return stmts
}

// dfxVisibleSectionText returns the section without the bodies of HTML blocks
// of type 2-5 (comments, processing instructions, declarations, and CDATA) and
// without HTML comments inside rendered raw HTML blocks, prose, or tails.
// HTML tags outside code blocks are stripped so `window_start = ...` inside
// tags like `<code>...</code>` remains visible.
func dfxVisibleSectionText(section string) string {
	walked := dfxWalkComments(strings.Split(dfxNormalizeEOL(section), "\n"), false, false, false)
	out := make([]string, len(walked))
	for i, w := range walked {
		switch w.step.kind {
		case dfxEventProse, dfxEventHTML:
			out[i] = dfxStripHTMLTags(w.visible, true)
		default:
			out[i] = w.visible
		}
	}
	return strings.Join(out, "\n")
}

func dfxDataformFlagTakesValue(flagPart string) bool {
	switch flagPart {
	case "--tags", "--tag",
		"--actions", "--action",
		"--vars", "--var",
		"--project-dir", "--projectDir",
		"--credentials",
		"--schema-suffix", "--schemaSuffix",
		"--table-prefix", "--tablePrefix",
		"--timeout":
		return true
	default:
		return false
	}
}

func dfxIsKnownDataformBoolFlag(flagPart string) bool {
	switch flagPart {
	case "--full-refresh", "--fullRefresh",
		"--dry-run", "--dryRun",
		"--include-deps", "--includeDeps",
		"--include-dependents", "--includeDependents",
		"--json", "--watch", "--help", "-h", "--version", "-v":
		return true
	default:
		return false
	}
}

func dfxIsDataformSubcommand(word string) bool {
	switch word {
	case "run", "compile", "test", "init", "init-creds", "install", "format", "help":
		return true
	default:
		return false
	}
}

// dfxFindDataformRunArgs locates a `dataform ... run` invocation (including
// env prefixes, options before `run`, or `npx [-p @dataform/cli] ...`) and
// returns the arguments before `run` and following `run` separately.
func dfxFindDataformRunArgs(words []string) ([]string, []string, bool) {
	idx := 0
	for idx < len(words) && dfxIsShellEnvAssign(words[idx]) {
		idx++
	}
	if idx < len(words) && words[idx] == "env" {
		idx++
		for idx < len(words) && (dfxIsShellEnvAssign(words[idx]) || strings.HasPrefix(words[idx], "-")) {
			idx++
		}
	}
	if idx < len(words) && path.Base(words[idx]) == "npx" {
		idx++
		for idx < len(words) && strings.HasPrefix(words[idx], "-") {
			flagPart, _, hasEq := strings.Cut(words[idx], "=")
			idx++
			if !hasEq && (flagPart == "-p" || flagPart == "--package") && idx < len(words) {
				idx++
			}
		}
	}
	if idx >= len(words) {
		return nil, nil, false
	}
	bin := words[idx]
	base := path.Base(bin)
	isDataform := base == "dataform" || bin == "@dataform/cli" || strings.HasPrefix(bin, "@dataform/cli@")
	if !isDataform {
		return nil, nil, false
	}
	rest := words[idx+1:]
	for i := 0; i < len(rest); {
		w := rest[i]
		if w == "--" {
			i++
			continue
		}
		if !strings.HasPrefix(w, "-") || w == "-" {
			if w == "run" {
				return rest[:i], rest[i+1:], true
			}
			return nil, nil, false
		}
		flagPart, _, hasEq := strings.Cut(w, "=")
		if hasEq {
			i++
			continue
		}
		hasNextVal := i+1 < len(rest) && !strings.HasPrefix(rest[i+1], "-")
		if dfxIsKnownDataformBoolFlag(flagPart) {
			hasExplicitBoolVal := hasNextVal &&
				(rest[i+1] == "true" || rest[i+1] == "false")
			if hasExplicitBoolVal {
				i += 2
				continue
			}
			i++
			continue
		}
		if dfxDataformFlagTakesValue(flagPart) {
			runIsFlagVal := hasNextVal && rest[i+1] == "run" &&
				i+2 < len(rest) && dfxIsDataformSubcommand(rest[i+2])
			if hasNextVal && (rest[i+1] != "run" || runIsFlagVal) {
				i += 2
				continue
			}
			i++
			continue
		}
		hasLaterRun := i+2 < len(rest) && slices.Contains(rest[i+2:], "run")
		unknownValBeforeRun := hasNextVal &&
			rest[i+1] != "run" && hasLaterRun
		if unknownValBeforeRun {
			i += 2
			continue
		}
		i++
	}
	return nil, nil, false
}

// dfxCheckRepricingCommand verifies that the historical pricing repricing
// guidance in deploy/dataform/README.md includes an actual `dataform run`
// invocation targeting only the full `otel_marts` tag with a valid ISO-8601 UTC
// `--vars=run_timestamp=...` override (matching the documented `window_start`)
// and without `--full-refresh`, `--actions`, or unknown/filtering flags.
func dfxCheckRepricingCommand(p *dashProblems, text string, lookback int) {
	section, ok := dfxExtractRepricingSection(text)
	if !ok {
		p.addf("%s: missing **Editing historical pricing rows.** section", dfxDoc)
		return
	}

	squashedSection := dashSquash(dfxVisibleSectionText(section))
	foundCmds := 0
	for _, stmt := range dfxRepricingStatements(section) {
		words := splitQuickstartShellWords(stmt)
		preArgs, postArgs, ok := dfxFindDataformRunArgs(words)
		if !ok {
			continue
		}
		foundCmds++
		dfxValidateRepricingInvocation(p, stmt, preArgs, postArgs, squashedSection, lookback)
	}
	if foundCmds == 0 {
		p.addf("%s: repricing section missing example `dataform run --tags %s --vars=run_timestamp=...` command", dfxDoc, dfxTag)
	}
}

func dfxValidateRepricingInvocation(p *dashProblems, stmt string, preArgs, postArgs []string, squashedSection string, lookback int) {
	tags := map[string]bool{}
	vars := map[string]string{}
	varsFlags := 0
	hasFullRefresh := false
	hasActions := false

	parseCSV := func(val string, out map[string]bool) bool {
		added := false
		for _, part := range strings.Split(val, ",") {
			if t := strings.TrimSpace(part); t != "" {
				out[t] = true
				added = true
			}
		}
		return added
	}

	parseVars := func(val string, out map[string]string) bool {
		if strings.TrimSpace(val) == "" {
			return false
		}
		for _, part := range strings.Split(val, ",") {
			k, v, ok := strings.Cut(part, "=")
			if !ok || strings.TrimSpace(k) == "" || strings.TrimSpace(v) == "" {
				return false
			}
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
		return true
	}

	validateArgs := func(args []string) {
		consumeValue := func(flagLabel, valPart string, hasEq bool, i *int) (string, bool) {
			if hasEq {
				return valPart, true
			}
			if *i+1 >= len(args) || strings.HasPrefix(args[*i+1], "-") {
				p.addf("%s: repricing dataform run flag %s is missing its value: %s", dfxDoc, flagLabel, stmt)
				return "", false
			}
			*i++
			return args[*i], true
		}

		for i := 0; i < len(args); i++ {
			w := args[i]
			if w == "--" {
				p.addf("%s: repricing dataform run command must not use -- argument separator: %s", dfxDoc, stmt)
				continue
			}
			if !strings.HasPrefix(w, "-") || w == "-" {
				p.addf("%s: repricing dataform run command has unexpected positional argument %q: %s", dfxDoc, w, stmt)
				continue
			}
			flagPart, valPart, hasEq := strings.Cut(w, "=")
			switch flagPart {
			case "--full-refresh", "--fullRefresh":
				hasFullRefresh = true
				if !hasEq && i+1 < len(args) && (args[i+1] == "true" || args[i+1] == "false") {
					i++
				}
			case "--actions", "--action":
				hasActions = true
				if !hasEq && i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
					i++
				}
			case "--tags":
				val, ok := consumeValue(flagPart, valPart, hasEq, &i)
				if ok && !parseCSV(val, tags) {
					p.addf("%s: repricing dataform run flag %s has empty tag list: %s", dfxDoc, flagPart, stmt)
				}
			case "--vars":
				varsFlags++
				val, ok := consumeValue(flagPart, valPart, hasEq, &i)
				if ok && !parseVars(val, vars) {
					p.addf("%s: repricing dataform run flag %s must contain non-empty key=value entries: %s", dfxDoc, flagPart, stmt)
				}
			case "--project-dir", "--credentials":
				val, ok := consumeValue(flagPart, valPart, hasEq, &i)
				if ok && strings.TrimSpace(val) == "" {
					p.addf("%s: repricing dataform run flag %s is missing its value: %s", dfxDoc, flagPart, stmt)
				}
			default:
				p.addf("%s: repricing dataform run command uses disallowed flag %q: %s", dfxDoc, flagPart, stmt)
				if dfxIsKnownDataformBoolFlag(flagPart) && !hasEq && i+1 < len(args) && (args[i+1] == "true" || args[i+1] == "false") {
					i++
				}
			}
		}
	}

	validateArgs(preArgs)
	validateArgs(postArgs)

	if hasFullRefresh {
		p.addf("%s: repricing dataform run command must not pass --full-refresh: %s", dfxDoc, stmt)
	}
	if hasActions {
		p.addf("%s: repricing dataform run command must run the full %s tag without --actions: %s", dfxDoc, dfxTag, stmt)
	}
	if varsFlags > 1 {
		p.addf("%s: repricing dataform run command must pass a single --vars flag (got %d): %s", dfxDoc, varsFlags, stmt)
	}
	if len(tags) != 1 || !tags[dfxTag] {
		p.addf("%s: repricing dataform run command must pass --tags %s (and no extra tags): %s", dfxDoc, dfxTag, stmt)
	}
	runTS, hasRunTS := vars["run_timestamp"]
	if !hasRunTS || runTS == "" {
		p.addf("%s: repricing dataform run command missing --vars=run_timestamp=<ISO-8601 UTC>: %s", dfxDoc, stmt)
		return
	}
	if !dfxRunTimestampUTCRE.MatchString(runTS) {
		p.addf("%s: repricing dataform run command --vars=run_timestamp=%q must be a valid ISO-8601 UTC timestamp: %s", dfxDoc, runTS, stmt)
		return
	}
	parsed, err := time.Parse(time.RFC3339, runTS)
	if err != nil {
		p.addf("%s: repricing dataform run command --vars=run_timestamp=%q is not a valid RFC3339 timestamp (%v): %s", dfxDoc, runTS, err, stmt)
		return
	}
	wantWindow := parsed.UTC().Truncate(time.Hour).Add(-time.Duration(lookback) * time.Hour).Format("2006-01-02 15:04:05+00")
	if !strings.Contains(squashedSection, "window_start = "+wantWindow) {
		p.addf("%s: repricing section must document window_start = %s matching --vars=run_timestamp=%s with %dh lookback", dfxDoc, wantWindow, runTS, lookback)
	}
}

// dfxSquashSQLComments strips leading SQL comment markers per line and
// collapses whitespace so prose checks on .sqlx comments survive line wrapping.
func dfxSquashSQLComments(src string) string {
	var lines []string
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "--")
		line = strings.TrimPrefix(line, "/*")
		line = strings.TrimSuffix(line, "*/")
		line = strings.TrimPrefix(line, "*")
		lines = append(lines, strings.TrimSpace(line))
	}
	return dashSquash(strings.Join(lines, " "))
}

func TestDataformRepricingCommandGuards(t *testing.T) {
	base := "**Editing historical pricing rows.** Reprice with " +
		"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
		"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
		"**Upgrading an existing deployment.** Run `dataform run --tags otel_marts --full-refresh` once.\n"
	// listIntro keeps the only valid repricing command inside a list item, after
	// a heading nested in that item (the shape of
	// accepts_numbered_list_3space_heading_keeps_section_open). Accept cases that
	// start with it also fail when the section extractor ignores containers, so
	// they cannot pass with the container tracking switched off.
	listIntro := "**Editing historical pricing rows.** Steps:\n\n" +
		"1. Reprice\n" +
		"   ### Example\n" +
		"   `dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
		"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n"

	check := func(md string) []string {
		var p dashProblems
		dfxCheckRepricingCommand(&p, md, 3)
		return p
	}
	if probs := check(base); len(probs) != 0 {
		t.Fatalf("base repricing doc failed: %v", probs)
	}

	acceptCases := []struct {
		name string
		md   string
	}{
		{
			name: "soft_wrapped_inline_bold_does_not_truncate_section",
			md: "**Editing historical pricing rows.** Do\n**not** drop history; run " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"### Upgrading an existing deployment\nRun `dataform run --tags otel_marts --full-refresh` once.\n",
		},
		{
			name: "indented_fenced_block_with_project_dir",
			md: "**Editing historical pricing rows.** Example (`window_start = 2026-01-14 12:00:00+00`):\n\n" +
				"   ```bash\n" +
				"   dataform run --project-dir deploy/dataform --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.** Run `dataform run --tags otel_marts --full-refresh` once.\n",
		},
		{
			name: "ignores_non_run_dataform_subcommands",
			md: "**Editing historical pricing rows.** Run `dataform compile`, `dataform init-creds bigquery`, " +
				"`dataform --project-dir run compile`, `dataform --version`, then " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n",
		},
		{
			name: "pre_run_project_dir_with_value",
			md: "**Editing historical pricing rows.** Run " +
				"`dataform --project-dir deploy/dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n",
		},
		{
			name: "control_column_0_bold_after_blank_ends_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"**Next section.**\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "three_space_indented_atx_heading_ends_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"   ## Next section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "empty_atx_heading_ends_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"###\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "blockquote_fence_implicit_close_before_next_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"> ```bash\n" +
				"> echo safe\n\n" +
				"**Upgrading an existing deployment.**\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "numbered_list_3space_heading_keeps_section_open",
			md: "**Editing historical pricing rows.** Steps:\n\n" +
				"1. Reprice\n" +
				"   ### Example\n" +
				"   `dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			name: "bullet_list_2space_heading_keeps_section_open",
			md: "**Editing historical pricing rows.** Steps:\n\n" +
				"- Reprice\n" +
				"  ### Example\n" +
				"  `dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			name: "ten_dot_list_4space_heading_keeps_section_open",
			md: "**Editing historical pricing rows.** Steps:\n\n" +
				"10. Reprice\n" +
				"    ### Example\n" +
				"    `dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			name: "ten_dot_list_3space_heading_closes_item_and_ends_section",
			md: listIntro +
				"10. Reprice\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "unindented_paragraph_after_blank_closes_list_before_3space_heading",
			md: listIntro +
				"1. Reprice\n\n" +
				"Done.\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "blank_line_within_list_keeps_item_alive_for_3space_heading",
			md: "**Editing historical pricing rows.** Steps:\n\n" +
				"1. Reprice\n\n" +
				"   ### Example\n" +
				"   `dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			name: "tab_indented_list_heading_keeps_section_open",
			md: "**Editing historical pricing rows.** Steps:\n\n" +
				"1.\tReprice\n" +
				"\t### Example\n" +
				"\t`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n",
		},
		{
			name: "tab_after_numbered_marker_3space_heading_closes_item_and_ends_section",
			md: listIntro +
				"1.\tReprice\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "list_unindented_atx_heading_without_blank_ends_section",
			md: listIntro +
				"1. Reprice\n" +
				"### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "compact_numbered_list_blockquote_safe_fence_and_next_section",
			md: "**Editing historical pricing rows.** Steps:\n\n" +
				"1. > ```bash\n" +
				"   > dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z\n" +
				"   > ```\n" +
				"   (sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"**Upgrading an existing deployment.**\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "empty_list_item_content_on_next_line_keeps_section_open",
			md: "**Editing historical pricing rows.** Steps:\n\n" +
				"1.\n" +
				"   ### Example\n" +
				"   `dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n",
		},
		{
			name: "empty_list_item_blank_line_closes_item_and_ends_section",
			md: listIntro +
				"1.\n\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "empty_list_item_two_blank_lines_closes_item_and_ends_section",
			md: listIntro +
				"1.\n\n\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "empty_list_item_minimum_indent_boundary_closes_10dot",
			md: listIntro +
				"10.\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "empty_list_item_minimum_indent_boundary_closes_1dot",
			md: listIntro +
				"1.\n" +
				"  ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "non_one_ordered_marker_does_not_interrupt_paragraph_before_3space_heading",
			md: listIntro +
				"Follow step\n" +
				"3. Example:\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "empty_list_marker_does_not_interrupt_paragraph_before_3space_heading",
			md: listIntro +
				"Follow step\n" +
				"1.\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "container_only_blockquote_line_followed_by_bold_heading_ends_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				">\n" +
				"**Upgrading an existing deployment.**\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "container_only_list_line_followed_by_bold_heading_ends_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1.\n" +
				"**Upgrading an existing deployment.**\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "spaced_thematic_break_closes_list_before_3space_heading",
			md: listIntro +
				"1. Reprice\n" +
				"- - -\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "asterisk_thematic_break_closes_list_before_3space_heading",
			md: listIntro +
				"1. Reprice\n" +
				"* * *\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "container_only_first_list_line_with_blank_keeps_item_open",
			md: "**Editing historical pricing rows.** Steps:\n\n" +
				"1. >\n\n" +
				"   ### Example\n" +
				"   `dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n",
		},
		{
			name: "star_bullet_list_2space_heading_keeps_section_open",
			md: "**Editing historical pricing rows.** Steps:\n\n" +
				"* Reprice\n" +
				"  ### Example\n" +
				"  `dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n",
		},
		{
			name: "plus_bullet_list_2space_heading_keeps_section_open",
			md: "**Editing historical pricing rows.** Steps:\n\n" +
				"+ Reprice\n" +
				"  ### Example\n" +
				"  `dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n",
		},
		{
			// The four-column ~~~sql line is paragraph text. If "3." opened a
			// list item, or fence openers ignored indentation, it would open a
			// SQL fence that hides the only valid example.
			name: "initial_paragraph_blocks_immediate_non_one_marker_before_heading",
			md: "**Editing historical pricing rows.** Reprice (sets `window_start = 2026-01-14 12:00:00+00`):\n" +
				"3. Example:\n" +
				"    ~~~sql\n" +
				"   `dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z`\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			// The backtick twin also needs code spans matched by the length of
			// their backtick strings: the three-backtick run in the paragraph
			// has no closer, so it stays literal text and cannot pair with the
			// backticks around the example.
			name: "initial_paragraph_blocks_immediate_non_one_marker_before_heading_backtick_sql",
			md: "**Editing historical pricing rows.** Reprice (sets `window_start = 2026-01-14 12:00:00+00`):\n" +
				"3. Example:\n" +
				"    ```sql\n" +
				"   `dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z`\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "indented_paragraph_continuation_preserves_paragraph_for_non_one_marker",
			md: listIntro +
				"Steps:\n" +
				"    lazy indented continuation\n" +
				"2. Example:\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "lt_prose_opens_paragraph_and_blocks_non_one_marker",
			md: listIntro +
				"< 3 hours\n" +
				"3. Example:\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "autolink_prose_opens_paragraph_and_blocks_non_one_marker",
			md: listIntro +
				"<https://example.com>\n" +
				"3. Example:\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "inline_html_prose_opens_paragraph_and_blocks_non_one_marker",
			md: listIntro +
				"<em>Note:</em> keep window\n" +
				"3. Example:\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "kbd_inline_html_opens_paragraph_and_blocks_non_one_marker",
			md: listIntro +
				"<kbd>Ctrl</kbd>\n" +
				"3. Example:\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "type7_html_tag_does_not_interrupt_open_paragraph",
			md: listIntro +
				"Details:\n" +
				"<custom-tag>\n" +
				"3. Example:\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "type6_html_block_interrupts_lazy_continuation_and_ends_at_blank_line",
			md: listIntro +
				"1. Reprice\n" +
				"<div>note</div>\n\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "unclosed_list_fence_blank_line_survives_dedent_to_bold_heading",
			md: listIntro +
				"1. ```bash\n" +
				"   echo safe\n\n" +
				"**Upgrading an existing deployment.**\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "unclosed_list_html_comment_blank_line_survives_dedent_to_bold_heading",
			md: listIntro +
				"1. <!--\n" +
				"   note\n\n" +
				"**Upgrading an existing deployment.**\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			name: "html_comment_body_is_not_scanned_for_commands",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!--\n" +
				"`dataform run --tags otel_marts --full-refresh`\n" +
				"```bash\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n" +
				"-->\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// The heredoc spans a blank line inside one indented code block, so
			// the script line is payload. Scanning each run of lines between
			// blank lines on its own would read it as a command with an invalid
			// run_timestamp.
			name: "indented_code_heredoc_continues_across_blank_line",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`), or save a script:\n\n" +
				"    cat > reprice.sh <<'EOF'\n" +
				"    #!/bin/sh\n" +
				"    set -eu\n" +
				"\n" +
				"    dataform run --tags otel_marts --vars=run_timestamp=\"$1\"\n" +
				"    EOF\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// Text after "-->" on the closing line renders, so it still
			// documents the window.
			name: "window_start_after_html_comment_close_counts",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z`.\n\n" +
				"<!-- shown below --> It sets `window_start = 2026-01-14 12:00:00+00`.\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// Commented-out <pre> inside a <details> block (no blank line after
			// <summary>) must not be scanned as visible.
			name: "commented_out_full_refresh_inside_details_html_block_is_ignored",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<details>\n" +
				"<summary>Legacy note</summary>\n" +
				"<!--\n" +
				"<pre>\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"</pre>\n" +
				"-->\n" +
				"</details>\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// Unclosed HTML comment inside <details> stays scoped to that raw
			// HTML block and does not swallow blocks after the blank line.
			name: "unclosed_html_comment_inside_details_ends_at_blank_line",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<details>\n" +
				"<summary>Draft</summary>\n" +
				"<!--\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"</details>\n\n" +
				"**Upgrading an existing deployment.**\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			// An unlabeled fence with backslash continuation inside <details>
			// must be parsed once as a continued command, not duplicated by the
			// code-span pass.
			name: "continued_command_in_unlabeled_fence_inside_details_is_parsed_once",
			md: "**Editing historical pricing rows.** Reprice (sets `window_start = 2026-01-14 12:00:00+00`):\n\n" +
				"<details>\n" +
				"<summary>Reprice command</summary>\n" +
				"```\n" +
				"dataform run --tags otel_marts \\\n" +
				"  --vars=run_timestamp=2026-01-14T15:00:00Z\n" +
				"```\n" +
				"</details>\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// GFM renders trailing backslashes literally inside inline code spans,
			// so only fenced or raw HTML commands join `\` continuations.
			name: "fenced_command_with_closing_details_tag_on_fence_closer_line",
			md: "**Editing historical pricing rows.** Reprice (sets `window_start = 2026-01-14 12:00:00+00`):\n\n" +
				"<details>\n" +
				"<summary>Reprice command</summary>\n" +
				"```\n" +
				"dataform run --tags otel_marts \\\n" +
				"  --vars=run_timestamp=2026-01-14T15:00:00Z\n" +
				"```</details>\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// An unclosed mid-paragraph `<!--` does not hide a valid command
			// or window_start in the same or following paragraph.
			name: "unclosed_mid_paragraph_comment_keeps_valid_command_visible",
			md: "**Editing historical pricing rows.** Note <!-- unclosed mid-paragraph\n" +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z`\n" +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// A reopened comment (`<!-- first --> <!-- second`) carries across
			// <pre> and prose until its own closing `-->`.
			name: "reopened_comment_carries_across_pre_and_prose_until_close",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!-- first --> <!-- second\n" +
				"<pre>\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"</pre>\n" +
				"`dataform run --tags otel_marts --full-refresh`\n" +
				"-->\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// A comment opened on the heading line hides commented-out lines
			// within that same paragraph, while an ATX heading starts a new
			// GFM block and ends the repricing section cleanly.
			name: "comment_opened_on_repricing_heading_line_hides_commented_prose",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`). <!--\n" +
				"Legacy note: `dataform run --tags otel_marts --full-refresh`\n" +
				"-->\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// An ATX heading inside an unclosed comment on the heading line
			// still starts a new GFM section, so commands after it are out of
			// the repricing section.
			name: "atx_heading_breaks_paragraph_comment_and_ends_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`). <!--\n" +
				"## Upgrading an existing deployment\n" +
				"-->\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
		},
		{
			// An unmatched backtick in a preceding heading inside a list item
			// does not pair across the heading boundary into a subsequent HTML
			// comment.
			name: "unmatched_backtick_in_heading_does_not_leak_into_next_comment",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. ### Heading with ` tick\n" +
				"   Note <!-- <code>dataform run --tags otel_marts --full-refresh</code> ` -->\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// An unmatched backtick in prose does not prevent comment stripping
			// of a later closed comment in the same paragraph.
			name: "unmatched_backtick_does_not_disable_prose_comment_stripping",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Literal ` tick <!-- `dataform run --tags otel_marts --full-refresh` --> here.\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// Heading inside a fenced code block before the real repricing
			// section is skipped.
			name: "heading_inside_fenced_code_block_before_section_is_skipped",
			md: "```markdown\n" +
				"**Editing historical pricing rows.**\n" +
				"```\n\n" +
				"**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// Heading inside a comment inside <details> before the real section
			// is skipped.
			name: "heading_inside_comment_inside_details_before_section_is_skipped",
			md: "<details>\n" +
				"<!--\n" +
				"**Editing historical pricing rows.**\n" +
				"-->\n" +
				"</details>\n\n" +
				"**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// Blockquoted HTML declaration does not match its opening `>` as
			// the declaration closer and expose the heading text inside it.
			name: "blockquoted_declaration_does_not_start_repricing_section",
			md: "> <!DOCTYPE **Editing historical pricing rows.**>\n\n" +
				"**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// Single-line <pre> around a valid command strips attached tags.
			name: "single_line_pre_tags_around_valid_command",
			md: "**Editing historical pricing rows.** Reprice (sets `window_start = 2026-01-14 12:00:00+00`):\n\n" +
				"<pre>dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z</pre>\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// A commented-out heading before the real section does not start
			// the repricing section early.
			name: "commented_out_heading_before_real_repricing_section_is_skipped",
			md: "<!--\n" +
				"**Editing historical pricing rows.**\n" +
				"-->\n\n" +
				"**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
		{
			// HTML comment marker inside a backtick code span in prose does
			// not swallow the rest of the paragraph.
			name: "comment_marker_inside_code_span_does_not_hide_command",
			md: "**Editing historical pricing rows.** Avoid `<!--` notes; run " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"**Upgrading an existing deployment.**\n",
		},
	}
	for _, tc := range acceptCases {
		t.Run("accepts_"+tc.name, func(t *testing.T) {
			if probs := check(tc.md); len(probs) != 0 {
				t.Fatalf("expected 0 problems, got %v", probs)
			}
		})
	}

	rejectCases := []struct {
		name    string
		md      string
		wantSub string
	}{
		{
			name:    "vars_swallowing_full_refresh",
			md:      strings.Replace(base, "--vars=run_timestamp=2026-01-14T15:00:00Z", "--vars --full-refresh --vars=run_timestamp=2026-01-14T15:00:00Z", 1),
			wantSub: "must not pass --full-refresh",
		},
		{
			name:    "tags_swallowing_full_refresh",
			md:      strings.Replace(base, "--tags otel_marts", "--tags --full-refresh --tags otel_marts", 1),
			wantSub: "must not pass --full-refresh",
		},
		{
			name:    "extra_tag_otel_log_marts",
			md:      strings.Replace(base, "--tags otel_marts", "--tags otel_marts,otel_log_marts", 1),
			wantSub: "and no extra tags",
		},
		{
			name:    "camelcase_fullRefresh",
			md:      strings.Replace(base, "--vars=run_timestamp=2026-01-14T15:00:00Z", "--vars=run_timestamp=2026-01-14T15:00:00Z --fullRefresh", 1),
			wantSub: "must not pass --full-refresh",
		},
		{
			name:    "singular_action_flag",
			md:      strings.Replace(base, "--vars=run_timestamp=2026-01-14T15:00:00Z", "--action m_gen_ai_model_costs_hourly --vars=run_timestamp=2026-01-14T15:00:00Z", 1),
			wantSub: "without --actions",
		},
		{
			name:    "disallowed_dry_run_flag",
			md:      strings.Replace(base, "--vars=run_timestamp=2026-01-14T15:00:00Z", "--dry-run --vars=run_timestamp=2026-01-14T15:00:00Z", 1),
			wantSub: `uses disallowed flag "--dry-run"`,
		},
		{
			name:    "double_dash_hiding_full_refresh",
			md:      strings.Replace(base, "--vars=run_timestamp=2026-01-14T15:00:00Z", "--vars=run_timestamp=2026-01-14T15:00:00Z -- --full-refresh", 1),
			wantSub: "must not pass --full-refresh",
		},
		{
			name:    "duplicate_vars_flags",
			md:      strings.Replace(base, "--vars=run_timestamp=2026-01-14T15:00:00Z", "--vars=run_timestamp=2026-01-14T15:00:00Z --vars=source_dataset=otel", 1),
			wantSub: "must pass a single --vars flag",
		},
		{
			name:    "malformed_vars_entry_without_equals",
			md:      strings.Replace(base, "--vars=run_timestamp=2026-01-14T15:00:00Z", "--vars=run_timestamp=2026-01-14T15:00:00Z,bogus", 1),
			wantSub: "must contain non-empty key=value entries",
		},
		{
			name: "second_broken_command_with_global_flag_and_4_backtick_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n" +
				"**Note:** avoid this:\n" +
				"   ````console\n" +
				"   dataform --project-dir=. run --tags otel_marts --full-refresh\n" +
				"   ````\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "npx_package_dataform_cli_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`npx -p @dataform/cli dataform run --tags otel_marts --full-refresh` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "multiline_inline_comment_then_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`# note\ndataform run --tags otel_marts --full-refresh` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "fenced_shell_comment_before_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"```bash\n" +
				"dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z\n" +
				"# Accidental second command after comment\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "fenced_blank_line_bold_before_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"```bash\n" +
				"echo ok\n\n" +
				"**not a heading**\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name:    "singular_tag_flag",
			md:      strings.Replace(base, "--tags otel_marts", "--tag otel_marts", 1),
			wantSub: `uses disallowed flag "--tag"`,
		},
		{
			name:    "pre_run_singular_tag_flag",
			md:      strings.Replace(base, "dataform run --tags otel_marts", "dataform --tag otel_marts run", 1),
			wantSub: `uses disallowed flag "--tag"`,
		},
		{
			name:    "single_dash_tags_flag",
			md:      strings.Replace(base, "--tags otel_marts", "-tags otel_marts", 1),
			wantSub: `uses disallowed flag "-tags"`,
		},
		{
			name:    "uppercase_tags_flag",
			md:      strings.Replace(base, "--tags otel_marts", "--TAGS otel_marts", 1),
			wantSub: `uses disallowed flag "--TAGS"`,
		},
		{
			name:    "pre_run_full_refresh_true",
			md:      strings.Replace(base, "dataform run", "dataform --full-refresh=true run", 1),
			wantSub: "must not pass --full-refresh",
		},
		{
			name:    "pre_run_full_refresh_flag",
			md:      strings.Replace(base, "dataform run", "dataform --full-refresh run", 1),
			wantSub: "must not pass --full-refresh",
		},
		{
			name:    "post_run_full_refresh_true",
			md:      strings.Replace(base, "--vars=run_timestamp=2026-01-14T15:00:00Z", "--vars=run_timestamp=2026-01-14T15:00:00Z --full-refresh=true", 1),
			wantSub: "must not pass --full-refresh",
		},
		{
			name:    "pre_run_dry_run_true",
			md:      strings.Replace(base, "dataform run", "dataform --dry-run=true run", 1),
			wantSub: `uses disallowed flag "--dry-run"`,
		},
		{
			name:    "pre_run_dry_run_flag",
			md:      strings.Replace(base, "dataform run", "dataform --dry-run run", 1),
			wantSub: `uses disallowed flag "--dry-run"`,
		},
		{
			name:    "post_run_dry_run_true",
			md:      strings.Replace(base, "--vars=run_timestamp=2026-01-14T15:00:00Z", "--vars=run_timestamp=2026-01-14T15:00:00Z --dry-run=true", 1),
			wantSub: `uses disallowed flag "--dry-run"`,
		},
		{
			name:    "pre_run_unknown_flag_with_value_before_full_refresh",
			md:      strings.Replace(base, "dataform run --tags otel_marts", "dataform --bogus val run --tags otel_marts --full-refresh", 1),
			wantSub: `uses disallowed flag "--bogus"`,
		},
		{
			name:    "pre_run_tags_missing_value_before_run",
			md:      strings.Replace(base, "dataform run --tags otel_marts", "dataform --tags run", 1),
			wantSub: "flag --tags is missing its value",
		},
		{
			name:    "pre_run_full_refresh_space_true",
			md:      strings.Replace(base, "dataform run", "dataform --full-refresh true run", 1),
			wantSub: "must not pass --full-refresh",
		},
		{
			name:    "pre_run_json_space_false_before_full_refresh",
			md:      strings.Replace(base, "dataform run --tags otel_marts", "dataform --json false run --tags otel_marts --full-refresh", 1),
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "blockquote_bold_tip_does_not_truncate_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"> **Tip:** avoid:\n\n" +
				"```bash\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "indented_bold_subheading_does_not_truncate_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"  **Command:**\n\n" +
				"```bash\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "blockquote_atx_note_does_not_truncate_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"> # Note\n\n" +
				"```bash\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "lone_cr_eol_inside_fenced_shell_comment",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\r\r" +
				"```bash\r" +
				"# comment with lone CR\r" +
				"dataform run --tags otel_marts --full-refresh\r" +
				"```\r\r" +
				"**Upgrading an existing deployment.**\r",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "tilde_fence_with_comment_before_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"~~~sh\n" +
				"# shell comment inside tilde fence\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"~~~\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "tilde_fence_containing_backticks_before_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"~~~sh\n" +
				"```\n" +
				"# comment after inner backticks\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"~~~\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "backtick_in_info_string_not_treated_as_sql_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n" +
				"```sql `SELECT 1`\n" +
				"```bash\n" +
				"# comment inside real bash fence\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "four_backtick_fence_containing_three_backticks",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"````bash\n" +
				"```\n" +
				"# comment inside 4-backtick fence\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"````\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "four_space_indented_hash_not_atx_heading",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"    # 4-space indented comment outside fence\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "blockquote_fenced_shell_comment_before_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"> ```bash\n" +
				"> # blockquote fence comment\n" +
				"> dataform run --tags otel_marts --full-refresh\n" +
				"> ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "nested_blockquote_fenced_shell_comment_before_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"> > ```bash\n" +
				"> > # nested blockquote fence comment\n" +
				"> > dataform run --tags otel_marts --full-refresh\n" +
				"> > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "top_level_fence_containing_blockquoted_backticks",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"```bash\n" +
				"> ```\n" +
				"# comment after blockquoted backticks\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "list_nested_blockquote_fence_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1.  Reprice:\n\n" +
				"    > ```bash\n" +
				"    > dataform run --tags otel_marts --full-refresh\n" +
				"    > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "tab_indented_list_blockquote_fence_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1.  Reprice:\n\n" +
				"\t> ```bash\n" +
				"\t> dataform run --tags otel_marts --full-refresh\n" +
				"\t> ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name:    "pre_run_unknown_flag_value_is_subcommand_word",
			md:      strings.Replace(base, "dataform run --tags otel_marts", "dataform --default-schema test run --tags otel_marts --full-refresh", 1),
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "blockquote_fence_implicit_close_then_inline_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"> ```bash\n> echo safe\n\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "info_string_fence_line_inside_fence_is_content",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"```bash\necho start\n```bash\n# comment\n" +
				"dataform run --tags otel_marts --full-refresh\n```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "numbered_list_3space_heading_before_quoted_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. Reprice\n" +
				"   ### Example\n" +
				"   > ```bash\n" +
				"   > dataform run --tags otel_marts --full-refresh\n" +
				"   > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "numbered_list_blank_line_3space_heading_before_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. Reprice\n\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "bullet_list_2space_heading_before_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"- Reprice\n" +
				"  ### Example\n" +
				"  ```bash\n" +
				"  dataform run --tags otel_marts --full-refresh\n" +
				"  ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "ten_dot_list_4space_heading_before_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"10. Reprice\n" +
				"    ### Example\n" +
				"    ```bash\n" +
				"    dataform run --tags otel_marts --full-refresh\n" +
				"    ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "five_post_spaces_list_3space_heading_before_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1.     Reprice\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "compact_numbered_list_blockquote_fence_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. > ```bash\n" +
				"   > dataform run --tags otel_marts --full-refresh\n" +
				"   > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "compact_paren_list_blockquote_fence_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1) > ```bash\n" +
				"   > dataform run --tags otel_marts --full-refresh\n" +
				"   > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "compact_bullet_list_blockquote_fence_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"- > ```bash\n" +
				"  > dataform run --tags otel_marts --full-refresh\n" +
				"  > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "compact_bullet_nested_blockquote_fence_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"- > > ```bash\n" +
				"  > > dataform run --tags otel_marts --full-refresh\n" +
				"  > > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "compact_numbered_bullet_blockquote_fence_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. - > ```bash\n" +
				"     > dataform run --tags otel_marts --full-refresh\n" +
				"     > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "compact_numbered_list_blockquote_fence_no_inversion",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. > ```bash\n" +
				"   > echo ok\n" +
				"   > ```\n\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "compact_blockquote_numbered_list_blockquote_fence_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"> 1. > ```bash\n" +
				">    > dataform run --tags otel_marts --full-refresh\n" +
				">    > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "compact_list_blockquote_fence_implicit_close_inline_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. > ```bash\n" +
				"   > echo safe\n\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "tab_continuation_numbered_list_heading_and_quoted_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. Reprice\n" +
				"\t### Example\n" +
				"\t> ```bash\n" +
				"\t> dataform run --tags otel_marts --full-refresh\n" +
				"\t> ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "empty_list_item_blank_line_does_not_invert_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1.\n\n" +
				"   ```bash\n" +
				"   echo ok\n" +
				"```\n\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "non_one_ordered_marker_does_not_interrupt_paragraph_or_invert_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Set vars for Lookback =\n" +
				"3. Example:\n\n" +
				"   ```bash\n" +
				"   echo ok\n" +
				"```\n\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "empty_list_marker_does_not_interrupt_paragraph_or_invert_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Set vars:\n" +
				"1.\n" +
				"   ```bash\n" +
				"   echo ok\n" +
				"```\n\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "list_paragraph_interrupted_by_unindented_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. Reprice with:\n" +
				"```bash\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "list_paragraph_interrupted_by_unindented_blockquote_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. Reprice with:\n" +
				"> ```bash\n" +
				"> dataform run --tags otel_marts --full-refresh\n" +
				"> ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "blockquote_paragraph_interrupted_by_bullet_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"> Reprice with:\n" +
				"- ```bash\n" +
				"  dataform run --tags otel_marts --full-refresh\n" +
				"  ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "lazy_continuation_keeps_item_open_for_nested_heading",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. Reprice with\n" +
				"lazy continuation text\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "implicitly_closed_blockquote_fence_flushed_before_next_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"> ```bash\n" +
				"> dataform run --tags otel_marts --full-refresh\n\n" +
				"```bash\n" +
				"echo ok\n" +
				"```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "nonempty_item_survives_two_blank_lines",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. Reprice\n\n\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "tab_after_marker_4space_continuation_heading_and_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1.\tReprice\n" +
				"    ### Example\n" +
				"    ```bash\n" +
				"    dataform run --tags otel_marts --full-refresh\n" +
				"    ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "nonblank_line_without_quote_closes_compact_list_quote_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. > ```bash\n" +
				"   > echo safe\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "partial_tab_carryover_rejects_4col_nested_sql_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				">\t  > ~~~sql\n" +
				"> > `dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "partial_tab_carryover_list_and_blockquote_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. Reprice\n" +
				"\t  > ```bash\n" +
				"\t  > dataform run --tags otel_marts --full-refresh\n" +
				"\t  > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "four_space_indented_gt_not_blockquote_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"    > ~~~sql\n" +
				"> Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "multi_digit_ordered_list_blockquote_fence_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"10. > ```bash\n" +
				"    > dataform run --tags otel_marts --full-refresh\n" +
				"    > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "star_bullet_blockquote_fence_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"* > ```bash\n" +
				"  > dataform run --tags otel_marts --full-refresh\n" +
				"  > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "plus_bullet_blockquote_fence_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"+ > ```bash\n" +
				"  > dataform run --tags otel_marts --full-refresh\n" +
				"  > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "container_only_first_list_line_blockquote_fence_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. >\n" +
				"   > ```bash\n" +
				"   > dataform run --tags otel_marts --full-refresh\n" +
				"   > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "nonblank_dedent_auto_closes_list_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. ```bash\n" +
				"   echo safe\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "unclosed_container_bash_fence_dedents_onto_sql_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. > ```bash\n" +
				"   > echo ok\n" +
				"```sql\n" +
				"SELECT 1;\n" +
				"```\n\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "unclosed_container_sql_fence_dedents_onto_bash_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"> ```sql\n" +
				"> SELECT 1;\n" +
				"```bash\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "empty_first_line_10dot_4space_heading_before_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"10.\n" +
				"    ### Example\n" +
				"    ```bash\n" +
				"    dataform run --tags otel_marts --full-refresh\n" +
				"    ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "dedent_to_sibling_ordered_item_resets_paragraph_state",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. Reprice the rows:\n" +
				"2. Example:\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "bullet_marker_interrupts_active_paragraph",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Steps:\n" +
				"- Reprice\n" +
				"  ### Example\n" +
				"  ```bash\n" +
				"  dataform run --tags otel_marts --full-refresh\n" +
				"  ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "ordered_one_marker_interrupts_active_paragraph",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Steps:\n" +
				"1. Reprice\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "leading_zero_one_ordered_marker_interrupts_paragraph",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Steps:\n" +
				"01. Reprice\n" +
				"    ### Example\n" +
				"    > ```bash\n" +
				"    > dataform run --tags otel_marts --full-refresh\n" +
				"    > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "paren_one_ordered_marker_interrupts_paragraph",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Steps:\n" +
				"1) Reprice\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "blockquote_wrapped_non_one_item_after_paragraph",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Steps:\n" +
				"> 2. ```bash\n" +
				">    dataform run --tags otel_marts --full-refresh\n" +
				">    ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "continuation_line_marks_empty_item_has_content",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1.\n" +
				"   Reprice\n\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "indented_code_does_not_block_non_one_ordered_list",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"    indented code\n" +
				"2. Reprice:\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "html_comment_block_does_not_block_non_one_ordered_list",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!-- note -->\n" +
				"2. Reprice:\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// A type 6 block runs to the next blank line: the list, heading, and
			// fence below are raw HTML text, which renders and is scanned.
			name: "type6_html_block_keeps_following_list_as_raw_html_text",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<div>note</div>\n" +
				"2. Reprice:\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Like type 6, a type 7 block runs to the next blank line.
			name: "type7_html_block_keeps_following_list_as_raw_html_text",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<custom-tag />\n" +
				"2. Reprice:\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "inline_html_lazy_continuation_keeps_item_open_for_heading",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. Reprice\n" +
				"<kbd>Ctrl</kbd>\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "setext_underline_does_not_block_non_one_ordered_list",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Details\n" +
				"===\n" +
				"2. Reprice:\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "standalone_equals_setext_opens_paragraph_before_non_one_marker",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"===\n" +
				"3. Example:\n\n" +
				"   ```bash\n" +
				"   echo ok\n" +
				"```\n\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "standalone_dash_setext_opens_paragraph_before_non_one_marker",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"--\n" +
				"3. Example:\n\n" +
				"   ```bash\n" +
				"   echo ok\n" +
				"```\n\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "tab_after_numbered_marker_with_fenced_4space_body",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1.\t```bash\n" +
				"    dataform run --tags otel_marts --full-refresh\n" +
				"    ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "type6_html_block_runs_to_blank_line_keeping_heading_and_command_in_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. Reprice\n" +
				"<div>note</div>\n" +
				"   ### Next Section\n" +
				"`dataform run --tags otel_marts --full-refresh`\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "type1_pre_block_closed_on_start_line_does_not_block_non_one_ordered_list",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<pre>x</pre>\n" +
				"2. Reprice:\n" +
				"   ### Example\n" +
				"   > ```bash\n" +
				"   > dataform run --tags otel_marts --full-refresh\n" +
				"   > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "type3_processing_instruction_closed_on_start_line_does_not_block_non_one_ordered_list",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<?php echo 1; ?>\n" +
				"2. Reprice:\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "type4_declaration_closed_on_start_line_does_not_block_non_one_ordered_list",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!DOCTYPE html>\n" +
				"2. Reprice:\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "type5_cdata_closed_on_start_line_does_not_block_non_one_ordered_list",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<![CDATA[x]]>\n" +
				"2. Reprice:\n" +
				"   ### Example\n" +
				"   ```bash\n" +
				"   dataform run --tags otel_marts --full-refresh\n" +
				"   ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "multiline_html_comment_closing_line_does_not_open_paragraph",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!--\n" +
				"note\n" +
				"-->\n" +
				"2. > ```bash\n" +
				"   > dataform run --tags otel_marts --full-refresh\n" +
				"   > ```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "compact_list_fence_inside_html_comment_does_not_count_as_example",
			md: "**Editing historical pricing rows.** Reprice (sets `window_start = 2026-01-14 12:00:00+00`):\n\n" +
				"<!--\n" +
				"1. ```bash\n" +
				"   dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z\n" +
				"   ```\n" +
				"-->\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "repricing section missing example",
		},
		{
			name: "html_comment_spanning_blank_line_does_not_end_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!--\n\n" +
				"**Draft note.**\n" +
				"-->\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "atx_heading_inside_html_comment_does_not_end_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!--\n" +
				"### Draft\n" +
				"-->\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "list_item_exit_closes_unterminated_html_comment",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. <!--\n" +
				"   note\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "fence_inside_type6_html_block_is_scanned_as_raw_text",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<details>\n" +
				"<summary>Old way</summary>\n" +
				"```bash\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n" +
				"</details>\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Code spans never cross leaf blocks, so the backtick runs in the
			// raw <details> block cannot pair with the backticks of the
			// paragraph after it.
			name: "backticks_in_details_block_do_not_hide_later_inline_command",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<details>\n" +
				"```sql\n" +
				"SELECT 1;\n" +
				"```\n" +
				"</details>\n\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// A backslash-escaped backtick is literal text, so it cannot pair
			// with the opening backtick of the command after it.
			name: "escaped_backtick_does_not_hide_later_inline_command",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Type \\` to quote, then avoid `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// An unmatched backtick is literal text inside its own leaf block,
			// so it cannot pair with the opening backtick of a command in a
			// later block.
			name: "unmatched_backtick_in_html_block_does_not_hide_later_inline_command",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<div>Wrap names in ` quotes.</div>\n\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "unmatched_backtick_in_earlier_paragraph_does_not_hide_later_inline_command",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Wrap names in ` quotes.\n\n" +
				"Then run `dataform run --tags otel_marts --full-refresh`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "compact_list_item_five_spaces_keeps_tilde_sql_as_indented_code",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1.     ~~~sql\n" +
				"   `dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// The backticks of the indented code line are code text, so they
			// cannot pair with the backticks of the paragraph after it.
			name: "compact_list_item_five_spaces_keeps_backtick_sql_as_indented_code",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1.     ```sql\n" +
				"   `dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "four_space_tilde_sql_after_blank_is_indented_code_not_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"    ~~~sql\n" +
				"`dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "four_space_backtick_sql_after_blank_is_indented_code_not_fence",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"    ```sql\n" +
				"`dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "four_space_fence_closer_does_not_end_bash_fence_early",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"```bash\n" +
				"echo safe\n" +
				"    ```\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "indented_code_block_commands_are_scanned",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"    dataform run --tags otel_marts --full-refresh\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "global_flag_command_in_4space_indented_code_block",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n" +
				"Avoid this:\n\n" +
				"    ````console\n" +
				"    dataform --project-dir=. run --tags otel_marts --full-refresh\n" +
				"    ````\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "command_in_pre_block_is_scanned",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<pre>\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"</pre>\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Each list item holds its own indented code block, so the trailing
			// backslash in the first item cannot join the second item's command.
			name: "sibling_list_items_hold_separate_indented_code_blocks",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1.     echo \\\n" +
				"2.     dataform run --tags otel_marts --full-refresh\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Each <pre> line starts its own HTML block, so the heredoc opened in
			// the first block cannot swallow the command in the second.
			name: "adjacent_pre_blocks_are_scanned_separately",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<pre>cat <<EOF # </pre>\n" +
				"<pre>\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"</pre>\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// The indented code block in the blockquote ends with the
			// blockquote, so its trailing backslash cannot pull in the top-level
			// code line after it.
			name: "blockquote_exit_ends_indented_code_block",
			md: "**Editing historical pricing rows.** Reprice (sets `window_start = 2026-01-14 12:00:00+00`):\n\n" +
				">     dataform run --tags otel_marts \\\n" +
				"    --vars=run_timestamp=2026-01-14T15:00:00Z\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "missing --vars=run_timestamp",
		},
		{
			// A blank line without ">" closes the blockquote, so the top-level
			// indented code after it is a new block that the heredoc opened in
			// the blockquote cannot swallow.
			name: "blank_line_that_closes_blockquote_ends_indented_code_block",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				">     cat > reprice.sh <<'EOF'\n" +
				">     #!/bin/sh\n" +
				"\n" +
				"    dataform run --tags otel_marts --full-refresh\n" +
				"    EOF\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// A line that opens a blockquote ends the top-level indented code
			// block before it.
			name: "blockquote_open_ends_top_level_indented_code_block",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"    cat > reprice.sh <<'EOF'\n" +
				">     dataform run --tags otel_marts --full-refresh\n" +
				">     EOF\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Text after the end marker of a comment, processing instruction,
			// declaration, or CDATA block renders, so it is scanned even though
			// the rest of the block is not.
			name: "code_span_after_single_line_html_comment_is_scanned",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!-- note --> `dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "code_span_after_multiline_html_comment_close_is_scanned",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!--\n" +
				"note\n" +
				"--> `dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "code_span_after_processing_instruction_close_is_scanned",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<?php echo 1; ?> `dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "code_span_after_declaration_close_is_scanned",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!DOCTYPE html> `dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "code_span_after_cdata_close_is_scanned",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<![CDATA[x]]> `dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "raw_command_after_html_comment_close_is_scanned",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!-- note --> dataform run --tags otel_marts --full-refresh\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Comment bodies do not render, so they cannot document the window.
			name: "window_start_inside_html_comment_does_not_count",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z`.\n\n" +
				"<!--\n" +
				"This sets `window_start = 2026-01-14 12:00:00+00`.\n" +
				"-->\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must document window_start = 2026-01-14 12:00:00+00",
		},
		{
			// Commenting out the only <pre> example inside <details> leaves no
			// visible example.
			name: "commented_out_pre_example_inside_details_leaves_no_example",
			md: "**Editing historical pricing rows.** Reprice (sets `window_start = 2026-01-14 12:00:00+00`):\n\n" +
				"<details>\n" +
				"<summary>Example</summary>\n" +
				"<!--\n" +
				"<pre>\n" +
				"dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z\n" +
				"</pre>\n" +
				"-->\n" +
				"</details>\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "repricing section missing example",
		},
		{
			// window_start inside an HTML comment inside <details> does not count.
			name: "window_start_inside_comment_inside_details_does_not_count",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z`.\n\n" +
				"<details>\n" +
				"<summary>Window</summary>\n" +
				"<!--\n" +
				"This sets `window_start = 2026-01-14 12:00:00+00`.\n" +
				"-->\n" +
				"</details>\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must document window_start = 2026-01-14 12:00:00+00",
		},
		{
			// Attached <pre>...</pre> tags on one line must not hide a command.
			name: "single_line_pre_tags_attached_to_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<pre>dataform run --tags otel_marts --full-refresh</pre>\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Attached <pre>...</pre> tags inside <details> must not hide a command.
			name: "single_line_pre_tags_inside_details_attached_to_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<details>\n" +
				"<summary>Legacy</summary>\n" +
				"<pre>dataform run --tags otel_marts --full-refresh</pre>\n" +
				"</details>\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Attached <pre>...</pre> inside a single-line <details><summary>...</summary>...</details>.
			name: "single_line_details_summary_pre_attached_to_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<details><summary>Legacy</summary><pre>dataform run --tags otel_marts --full-refresh</pre></details>\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Inline <code>...</code> inside prose is scanned too.
			name: "inline_code_html_tags_in_prose_attached_to_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Avoid <code>dataform run --tags otel_marts --full-refresh</code>.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Text after a second HTML comment close on the same line is scanned.
			name: "raw_command_after_second_html_comment_close_on_same_line",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!-- first --> <!-- second --> dataform run --tags otel_marts --full-refresh\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "code_span_after_second_html_comment_close_on_same_line",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!-- first --> <!-- second --> `dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// A second HTML comment opened on the tail line of a first comment
			// still hides commands until its own closing marker.
			name: "second_comment_opened_on_closing_line_hides_example",
			md: "**Editing historical pricing rows.** Reprice (sets `window_start = 2026-01-14 12:00:00+00`):\n\n" +
				"<!-- first --> <!-- second\n" +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z`\n" +
				"-->\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "repricing section missing example",
		},
		{
			// Wrapping the entire repricing section in an HTML comment leaves no
			// visible repricing section.
			name: "wrapped_repricing_section_in_html_comment_is_missing",
			md: "<!--\n" +
				"**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n" +
				"-->\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "missing **Editing historical pricing rows.** section",
		},
		{
			// A single-line commented-out heading cannot start the section.
			name: "single_line_commented_repricing_section_is_missing",
			md: "<!-- **Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`). -->\n",
			wantSub: "missing **Editing historical pricing rows.** section",
		},
		{
			// A trailing `\` inside a prose inline code span is literal in GFM,
			// so it cannot be silently joined as a line continuation.
			name: "backslash_continuation_inside_inline_code_span_is_rejected",
			md: "**Editing historical pricing rows.** Reprice (sets `window_start = 2026-01-14 12:00:00+00`):\n\n" +
				"Run `dataform run --tags otel_marts \\\n" +
				"  --vars=run_timestamp=2026-01-14T15:00:00Z`.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "unexpected positional argument",
		},
		{
			// An unclosed mid-paragraph `<!--` does not hide commands in the
			// same paragraph or subsequent paragraphs.
			name: "unclosed_mid_paragraph_comment_still_catches_full_refresh_same_para",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Note <!-- unclosed\n" +
				"`dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			name: "unclosed_mid_paragraph_comment_does_not_hide_next_paragraph",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Note <!-- unclosed\n\n" +
				"`dataform run --tags otel_marts --full-refresh`\n" +
				"-->\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Stripping a comment between two inline code spans preserves a
			// space so the backticks do not glue into one span.
			name: "comment_between_two_inline_code_spans_preserves_separation",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"`echo ok`<!-- sep -->`dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// A `<!-- note -->` line closes a reopened tail comment so commands
			// after it are visible and checked.
			name: "type2_comment_line_closes_reopened_tail_comment",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!-- first --> <!-- second\n" +
				"<!-- note -->\n" +
				"`dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// `--> ## Not a heading` does not end the section early even when
			// `-->` closes a reopened comment.
			name: "closing_marker_before_hashes_does_not_end_section",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<!-- first --> <!-- second\n" +
				"--> ## Not a heading\n" +
				"`dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Comment opened on the heading line keeps subsequent commands in
			// the same paragraph/section once closed before any heading break.
			name: "comment_opened_on_heading_line_does_not_truncate_later_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`). <!--\n" +
				"Legacy note\n" +
				"-->\n" +
				"`dataform run --tags otel_marts --full-refresh`\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// In GFM an ATX heading inside a list item interrupts the preceding
			// paragraph, so an unclosed `<!--` before it stays literal and does
			// not hide a following command closed by `-->`.
			name: "atx_heading_in_list_interrupts_mid_paragraph_comment",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"1. Note <!-- see below\n" +
				"   ### Example\n" +
				"   `dataform run --tags otel_marts --full-refresh`\n" +
				"   -->\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// A thematic break interrupts the preceding paragraph, so an
			// unclosed `<!--` before it stays literal and does not hide a
			// following command closed by `-->`.
			name: "thematic_break_interrupts_mid_paragraph_comment",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Note <!-- old guidance\n" +
				"***\n" +
				"`dataform run --tags otel_marts --full-refresh`\n" +
				"-->\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Prose <code> and <pre> bodies must not split on backticks inside
			// the HTML element.
			name: "prose_code_tag_with_inline_backticks_is_not_split",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Avoid <code>dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z `--full-refresh`</code>.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "unexpected positional argument",
		},
		{
			name: "prose_pre_tag_with_inline_backticks_is_not_split",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Avoid <pre>dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z `--full-refresh`</pre>.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "unexpected positional argument",
		},
		{
			name: "prose_code_tag_with_multiline_backticks_scans_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"Run <code>echo `date\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"echo done`</code>.\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Inline `<summary>Legacy</summary>```bash` opens a fenced bash
			// block inside `<details>` without gluing `bash` onto `dataform`.
			name: "summary_tag_immediately_before_bash_fence_opener",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<details>\n" +
				"<summary>Legacy</summary>```bash\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```\n" +
				"</details>\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Backticks inside <pre> are literal text, not code spans.
			name: "pre_block_with_backticks_still_scans_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<pre>\n" +
				"echo `date\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"echo done`\n" +
				"</pre>\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Backticks inside <code> inside <details> are literal text, not
			// code spans.
			name: "code_tag_inside_details_with_backticks_still_scans_full_refresh",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<details>\n" +
				"<code>echo `date\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"echo done`</code>\n" +
				"</details>\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Closing fence followed by `</details>` on the same line must
			// still be scanned as a labeled fence, not glued to `bash`.
			name: "fenced_bash_inside_details_with_closing_tag_on_fence_line",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z` " +
				"(sets `window_start = 2026-01-14 12:00:00+00`).\n\n" +
				"<details>\n" +
				"<summary>Old way</summary>\n" +
				"```bash\n" +
				"dataform run --tags otel_marts --full-refresh\n" +
				"```</details>\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must not pass --full-refresh",
		},
		{
			// Prose and tail comments cannot document window_start.
			name: "window_start_inside_prose_comment_does_not_count",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z`.\n\n" +
				"Note <!-- This sets `window_start = 2026-01-14 12:00:00+00`. -->\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must document window_start = 2026-01-14 12:00:00+00",
		},
		{
			name: "window_start_inside_tail_second_comment_does_not_count",
			md: "**Editing historical pricing rows.** Reprice with " +
				"`dataform run --tags otel_marts --vars=run_timestamp=2026-01-14T15:00:00Z`.\n\n" +
				"<!-- first --> <!-- This sets `window_start = 2026-01-14 12:00:00+00`. -->\n\n" +
				"**Upgrading an existing deployment.**\n",
			wantSub: "must document window_start = 2026-01-14 12:00:00+00",
		},
	}
	for _, tc := range rejectCases {
		t.Run("rejects_"+tc.name, func(t *testing.T) {
			probs := check(tc.md)
			if !containsText(probs, tc.wantSub) {
				t.Fatalf("dfxCheckRepricingCommand() = %v, want substring %q", probs, tc.wantSub)
			}
		})
	}

	t.Run("details_unlabeled_fence_parses_continued_command_once", func(t *testing.T) {
		sec := "**Editing historical pricing rows.** Reprice (sets `window_start = 2026-01-14 12:00:00+00`):\n\n" +
			"<details>\n" +
			"<summary>Reprice</summary>\n" +
			"```\n" +
			"dataform run --tags otel_marts \\\n" +
			"  --vars=run_timestamp=2026-01-14T15:00:00Z\n" +
			"```\n" +
			"</details>\n"
		var dataformCmds []string
		for _, stmt := range dfxRepricingStatements(sec) {
			if _, _, ok := dfxFindDataformRunArgs(splitQuickstartShellWords(stmt)); ok {
				dataformCmds = append(dataformCmds, stmt)
			}
		}
		if len(dataformCmds) != 1 {
			t.Fatalf("got %d dataform run commands (%v), want 1", len(dataformCmds), dataformCmds)
		}
	})
}

// TestDfxBlockParserLeafBlocks pins the leaf-block events that both repricing
// extractors read: HTML block start and end conditions for types 1-7, indented
// code, and the three-column limit on fence openers and closers. It also pins
// the step flags that end leaf blocks: container changes, HTML block starts,
// paragraph continuation, and the rendered tail of a type 2-5 block.
func TestDfxBlockParserLeafBlocks(t *testing.T) {
	// One letter per line: B blank, O fence open, F fence line, C fence close,
	// P prose, I indented code, H HTML block.
	letter := map[dfxBlockEventKind]byte{
		dfxEventBlank:        'B',
		dfxEventFenceOpen:    'O',
		dfxEventFenceLine:    'F',
		dfxEventFenceClose:   'C',
		dfxEventProse:        'P',
		dfxEventIndentedCode: 'I',
		dfxEventHTML:         'H',
	}
	for _, tc := range []struct {
		name, md, want string
	}{
		{"type1_script_ends_at_end_tag", "<script>\nlet a;\n</script>\nx", "HHHP"},
		{"type1_pre_closed_on_start_line", "<pre>x</pre>\nx", "HP"},
		{"type1_end_tag_is_case_insensitive", "<style>\np {}\n</STYLE>\nx", "HHHP"},
		{"type1_blank_line_is_content", "<textarea>\n\n</textarea>\nx", "HHHP"},
		{"type2_comment_spans_blank_line", "<!--\n\n-->\nx", "HHHP"},
		{"type2_comment_closed_by_its_start_marker", "<!-->\nx", "HP"},
		{"type3_processing_instruction", "<?php\n?>\nx", "HHP"},
		{"type4_declaration", "<!DOCTYPE\nhtml>\nx", "HHP"},
		{"type5_cdata", "<![CDATA[\nx\n]]>\nx", "HHHP"},
		{"type6_runs_to_blank_line", "<div>\n### x\n\n### y", "HHBP"},
		{"type7_runs_to_blank_line", "<custom-tag>\n1. x\n\nx", "HHBP"},
		{"type7_cannot_interrupt_paragraph", "x\n<custom-tag>\ny", "PPP"},
		{"blockquote_exit_ends_comment", "> <!--\n> x\ny -->", "HHP"},
		{"list_item_keeps_comment_across_blank_line", "1. <!--\n\n   -->\nx", "HHHP"},
		{"list_item_exit_ends_type6", "1. <div>\n   x\ny", "HHP"},
		{"four_space_comment_is_indented_code", "    <!--\nx", "IP"},
		{"four_space_fence_is_indented_code", "    ```bash\nx", "IP"},
		{"four_space_closer_is_fence_content", "```\n    ```\n```", "OFC"},
		{"five_spaces_after_marker_is_indented_code", "1.     ~~~sql\n   x", "IP"},
		{"four_space_fence_continues_paragraph", "x\n    ```bash", "PP"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var p dfxBlockParser
			var got []byte
			for _, line := range strings.Split(tc.md, "\n") {
				got = append(got, letter[p.step(line).kind])
			}
			if string(got) != tc.want {
				t.Errorf("events for %q = %s, want %s", tc.md, got, tc.want)
			}
		})
	}

	// The step flags that end leaf blocks, one token per line: c closed a
	// container, o opened one, s started an HTML block, ~ continued the
	// paragraph, |text is the rendered tail after a type 2-5 end marker, and -
	// is none of these.
	flags := func(s dfxBlockStep) string {
		var b strings.Builder
		if s.closedContainers {
			b.WriteByte('c')
		}
		if s.openedContainers {
			b.WriteByte('o')
		}
		if s.htmlStart {
			b.WriteByte('s')
		}
		if s.continuesParagraph {
			b.WriteByte('~')
		}
		if s.htmlTail != "" {
			b.WriteString("|" + s.htmlTail)
		}
		if b.Len() == 0 {
			return "-"
		}
		return b.String()
	}
	for _, tc := range []struct {
		name, md, want string
	}{
		{"paragraph_continues_until_heading", "a\nb\n# c\nd", "- ~ - -"},
		{"setext_underline_ends_paragraph", "a\n===\nb", "- - -"},
		{"lazy_line_continues_blockquote_paragraph", "> a\nb", "o ~"},
		{"lazy_line_continues_list_paragraph", "1. a\nb", "o ~"},
		{"sibling_list_items_close_and_open", "1.     a\n2.     b", "o co"},
		{"blockquote_exit_closes_container", ">     a\n    b", "o c"},
		{"blank_line_closes_blockquote", "> a\n\n    b", "o c -"},
		{"blank_line_keeps_list_item", "1. a\n\n   b", "o - -"},
		{"blockquote_opens_after_indented_code", "    a\n> b", "- o"},
		{"each_html_block_starts", "<pre>a</pre>\n<pre>\nb\n</pre>", "s s - -"},
		{"comments_closed_by_their_start_marker", "<!-->\n<!--->", "s s"},
		{"comment_tail_on_start_line", "<!-- a --> b\nc", "s|b -"},
		{"comment_tail_on_closing_line", "<!--\na\n--> b", "s - |b"},
		{"processing_instruction_tail", "<?a ?> b", "s|b"},
		{"declaration_tail", "<!A b> c", "s|c"},
		{"cdata_tail", "<![CDATA[a]]> b", "s|b"},
	} {
		t.Run("flags_"+tc.name, func(t *testing.T) {
			var p dfxBlockParser
			var got []string
			for _, line := range strings.Split(tc.md, "\n") {
				got = append(got, flags(p.step(line)))
			}
			if g := strings.Join(got, " "); g != tc.want {
				t.Errorf("flags for %q = %s, want %s", tc.md, g, tc.want)
			}
		})
	}
}
