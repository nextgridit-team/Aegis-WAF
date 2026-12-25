package app

import (
	"io"
	"strings"
	"unicode/utf8"
)

// aegisXMLStartTagGuard hands the decoder its input one byte at a time and
// ends the input inside a start tag that holds more attributes than the caller
// can still keep. encoding/xml builds the whole attribute list of a tag before
// it returns the tag, so the value limit applied to the returned list comes
// too late: one tag of millions of attributes is allocated in full first (the
// stock reader measured 12.5 MiB of " a" peaking above 1 GiB of heap).
//
// It follows the decoder's own reading of a start tag in non-strict mode
// (attributes without a value, values without quotes), and only inside a token
// that the decoder is about to read as a start tag, so text, comments, CDATA
// sections, processing instructions and directives are never counted.
//
// Namespace declarations are counted like any other attribute. The reader keeps
// them out of its attribute values (issue #165), so a tag with more namespace
// declarations than the value limit allows is cut and refused although its
// inspected values alone would fit; the bound errs towards refusing.
type aegisXMLStartTagGuard struct {
	r        io.Reader
	buf      [4096]byte
	pos, end int   // unread bytes are buf[pos:end]
	err      error // what r returned with the last bytes read
	read     int64 // bytes handed to the decoder
	last     byte  // the last of them
	state    int
	quote    byte
	attrs    int  // attributes begun in the current start tag
	room     int  // values the caller can still keep
	cut      bool // the input was ended inside a start tag
}

// The states of the start-tag guard, one per position the decoder reading a
// start tag non-strictly can be in.
const (
	aegisXMLTagNone      = iota // not in a start tag
	aegisXMLTagFirst            // the next byte is the first of a token
	aegisXMLTagSecond           // after '<'
	aegisXMLTagName             // in the element name
	aegisXMLTagBetween          // where an attribute, '/' or '>' may follow
	aegisXMLTagAttrName         // in an attribute name
	aegisXMLTagAfterName        // after an attribute name: '=' or the next attribute
	aegisXMLTagAfterEq          // after '=': a quoted or an unquoted value
	aegisXMLTagQuoted           // in a quoted value
	aegisXMLTagUnquoted         // in an unquoted value
)

// aegisXMLTagStep is what one input byte does to the guard: the state for the
// next byte, whether the byte begins an attribute past room+1 (the first count
// that shows the caller the limit is passed), and whether the same byte is
// read again under the new state.
type aegisXMLTagStep struct {
	state int
	over  bool
	again bool
}

// aegisXMLTagSteps routes each state to the handler for its input byte.
var aegisXMLTagSteps = [...]func(*aegisXMLStartTagGuard, byte) aegisXMLTagStep{
	aegisXMLTagNone:      aegisXMLStepNone,
	aegisXMLTagFirst:     aegisXMLStepFirst,
	aegisXMLTagSecond:    aegisXMLStepSecond,
	aegisXMLTagName:      aegisXMLStepName,
	aegisXMLTagBetween:   aegisXMLStepBetween,
	aegisXMLTagAttrName:  aegisXMLStepAttrName,
	aegisXMLTagAfterName: aegisXMLStepAfterName,
	aegisXMLTagAfterEq:   aegisXMLStepAfterEq,
	aegisXMLTagQuoted:    aegisXMLStepQuoted,
	aegisXMLTagUnquoted:  aegisXMLStepUnquoted,
}

// begin tells the guard that the decoder reads a new token from offset, and how
// many values the caller can still keep. The decoder may already hold the first
// byte of the token: it reads one byte ahead to find the end of text.
func (g *aegisXMLStartTagGuard) begin(offset int64, room int) {
	g.room, g.attrs = room, 0
	switch {
	case g.read == offset:
		g.state = aegisXMLTagFirst
	case g.read == offset+1 && g.last == '<':
		g.state = aegisXMLTagSecond
	default:
		g.state = aegisXMLTagNone
	}
}

// ReadByte returns the next byte of the input, ending it inside a start tag
// that holds one attribute more than the caller needs to see the limit is
// passed.
func (g *aegisXMLStartTagGuard) ReadByte() (byte, error) {
	if g.pos == g.end {
		if err := g.fill(); err != nil {
			return 0, err
		}
	}
	b := g.buf[g.pos]
	g.pos++
	if g.state != aegisXMLTagNone && g.overflows(b) {
		// b begins one attribute more than the caller needs to see that the
		// limit is passed. The decoder is between two attributes here, so '>'
		// in place of b closes the tag with the attributes read so far, and
		// the input ends there.
		g.cut = true
		g.pos, g.end, g.err = 0, 0, io.EOF
		b = '>'
	}
	g.read++
	g.last = b
	return b, nil
}

// fill reads the next bytes of the input into the empty buffer.
func (g *aegisXMLStartTagGuard) fill() error {
	for range 100 {
		if g.err != nil {
			return g.err
		}
		g.pos = 0
		g.end, g.err = g.r.Read(g.buf[:])
		if g.end > 0 {
			return nil
		}
	}
	return io.ErrNoProgress
}

// Read is here for xml.NewDecoder, which takes an io.Reader and then reads
// through ReadByte.
func (g *aegisXMLStartTagGuard) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b, err := g.ReadByte()
	if err != nil {
		return 0, err
	}
	p[0] = b
	return 1, nil
}

// overflows follows b through the start tag and reports whether b begins an
// attribute past room+1. At most one pass per state bounds the loop.
func (g *aegisXMLStartTagGuard) overflows(b byte) bool {
	for range len(aegisXMLTagSteps) {
		step := aegisXMLTagSteps[g.state](g, b)
		g.state = step.state
		if step.over || !step.again {
			return step.over
		}
	}
	return false
}

func aegisXMLStepNone(*aegisXMLStartTagGuard, byte) aegisXMLTagStep {
	return aegisXMLTagStep{state: aegisXMLTagNone}
}

func aegisXMLStepFirst(_ *aegisXMLStartTagGuard, b byte) aegisXMLTagStep {
	if b == '<' {
		return aegisXMLTagStep{state: aegisXMLTagSecond}
	}
	return aegisXMLTagStep{state: aegisXMLTagNone}
}

func aegisXMLStepSecond(_ *aegisXMLStartTagGuard, b byte) aegisXMLTagStep {
	if b == '/' || b == '?' || b == '!' {
		return aegisXMLTagStep{state: aegisXMLTagNone}
	}
	return aegisXMLTagStep{state: aegisXMLTagName, again: true}
}

func aegisXMLStepName(_ *aegisXMLStartTagGuard, b byte) aegisXMLTagStep {
	if isAegisXMLNameByte(b) {
		return aegisXMLTagStep{state: aegisXMLTagName}
	}
	return aegisXMLTagStep{state: aegisXMLTagBetween, again: true}
}

func aegisXMLStepBetween(g *aegisXMLStartTagGuard, b byte) aegisXMLTagStep {
	if b == '>' {
		return aegisXMLTagStep{state: aegisXMLTagNone}
	}
	if !isAegisXMLNameByte(b) {
		return aegisXMLTagStep{state: aegisXMLTagBetween}
	}
	if g.attrs > g.room {
		return aegisXMLTagStep{state: aegisXMLTagBetween, over: true}
	}
	g.attrs++
	return aegisXMLTagStep{state: aegisXMLTagAttrName}
}

func aegisXMLStepAttrName(_ *aegisXMLStartTagGuard, b byte) aegisXMLTagStep {
	if isAegisXMLNameByte(b) {
		return aegisXMLTagStep{state: aegisXMLTagAttrName}
	}
	return aegisXMLTagStep{state: aegisXMLTagAfterName, again: true}
}

func aegisXMLStepAfterName(_ *aegisXMLStartTagGuard, b byte) aegisXMLTagStep {
	if isAegisXMLSpace(b) {
		return aegisXMLTagStep{state: aegisXMLTagAfterName}
	}
	if b == '=' {
		return aegisXMLTagStep{state: aegisXMLTagAfterEq}
	}
	return aegisXMLTagStep{state: aegisXMLTagBetween, again: true}
}

func aegisXMLStepAfterEq(g *aegisXMLStartTagGuard, b byte) aegisXMLTagStep {
	if isAegisXMLSpace(b) {
		return aegisXMLTagStep{state: aegisXMLTagAfterEq}
	}
	if b == '"' || b == '\'' {
		g.quote = b
		return aegisXMLTagStep{state: aegisXMLTagQuoted}
	}
	return aegisXMLTagStep{state: aegisXMLTagUnquoted, again: true}
}

func aegisXMLStepQuoted(g *aegisXMLStartTagGuard, b byte) aegisXMLTagStep {
	if b == g.quote {
		return aegisXMLTagStep{state: aegisXMLTagBetween}
	}
	return aegisXMLTagStep{state: aegisXMLTagQuoted}
}

func aegisXMLStepUnquoted(_ *aegisXMLStartTagGuard, b byte) aegisXMLTagStep {
	// The bytes the decoder takes into an unquoted value.
	if b != '.' && b < utf8.RuneSelf && isAegisXMLNameByte(b) {
		return aegisXMLTagStep{state: aegisXMLTagUnquoted}
	}
	return aegisXMLTagStep{state: aegisXMLTagBetween, again: true}
}

// isAegisXMLNameByte reports whether the decoder takes b into a name.
func isAegisXMLNameByte(b byte) bool {
	if b >= utf8.RuneSelf {
		return true
	}
	return strings.IndexByte("_-.:0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", b) >= 0
}

// isAegisXMLSpace reports whether the decoder skips b as white space inside a tag.
func isAegisXMLSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}
