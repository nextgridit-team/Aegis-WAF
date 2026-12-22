package app

import (
	"bytes"
	"regexp"
	"slices"
)

// Code in binary content (issue #296). A PHP application that includes or
// stores what it receives runs PHP tags anywhere in an image, so an image may
// only be waived when no interpreter could run it.
//
// Looking for tags alone does not work: compressed data contains "<?" by
// chance about once in 64 KiB. But PHP compiles a file as a whole, and an
// error anywhere means that nothing runs. Random bytes hold such an error
// within a few hundred bytes of a chance tag. holdsCode therefore looks for a
// certain syntax error, and treats everything else as code.
//
// An error is certain when a bracket or quote does not match. The scan skips
// strings and comments like PHP does, and gives up, which counts as code, on
// syntax it does not follow. Bytes that are no PHP token are not taken as an
// error, because versions before 7.4 skip them.

// codeTags says which opening tags an interpreter accepts. The settings change
// what is a syntax error, so each combination is checked on its own.
type codeTags struct {
	php   bool // <?php and <?=
	short bool // <?
	asp   bool // <% (PHP before 7 with asp_tags, and JSP)
}

var codeInterpreters = []codeTags{
	{php: true}, {php: true, short: true}, {php: true, asp: true}, {php: true, short: true, asp: true}, {asp: true},
}

// codeMarkup lists markup that runs script, among it PHP's old script tag,
// which also ends PHP code, and the JSP comment, which hides code.
var codeMarkup = [][]byte{
	[]byte("<script"), []byte("</script"), []byte("<svg"), []byte("<iframe"), []byte("<img"),
	[]byte("<html"), []byte("<!doctype"), []byte("<%--"),
}

// codeHalt ends PHP code in front of data that is not compiled.
var codeHalt = []byte("__halt_compiler")

// codeXML is the start of an XML declaration or of the XMP metadata that photo
// editors write. As PHP, two names in a row are a syntax error.
var codeXML = regexp.MustCompile(`^(?:xml|xpacket)[ \t\r\n]+[a-z]+[ \t\r\n]*=`)

// holdsCode reports whether content may hold markup or code that a browser or
// an interpreter could run.
func holdsCode(content []byte) bool {
	tags, markup := findCodeTags(content)
	if markup || slices.ContainsFunc(tags, func(tag codeTag) bool { return tag.legible(content) }) {
		return true
	}
	for _, accepted := range codeInterpreters {
		scan := codeScan{content: content, tags: accepted}
		if scan.compiles(tags) {
			return true
		}
	}
	return false
}

// codeTag is the position of an opening tag and of the code behind it.
type codeTag struct{ start, end int }

// codeLegible is how many readable characters behind "<%" make it code.
const codeLegible = 8

// legible reports whether readable text follows a "<%" tag. ASP, JSP and Ruby
// templates share this tag but not PHP's syntax, so for them a mismatched
// bracket or quote proves nothing.
func (t codeTag) legible(content []byte) bool {
	if content[t.start+1] != '%' {
		return false
	}
	text := content[t.end:min(len(content), t.end+codeLegible)]
	return !slices.ContainsFunc(text, func(c byte) bool {
		return (c < ' ' || c > '~') && c != '\t' && c != '\r' && c != '\n'
	})
}

// findCodeTags returns the opening tags in content, and whether it holds
// markup.
func findCodeTags(content []byte) (tags []codeTag, markup bool) {
	for at := 0; ; at++ {
		next := bytes.IndexByte(content[at:], '<')
		if next < 0 {
			return tags, false
		}
		at += next
		rest := content[at:]
		for _, name := range codeMarkup {
			if codePrefix(rest, name) {
				return nil, true
			}
		}
		if length := codeTagLength(rest); length > 0 {
			tags = append(tags, codeTag{at, at + length})
		}
	}
}

// codePrefix reports whether text starts with a name, in any letter case.
func codePrefix(text, name []byte) bool {
	return len(text) >= len(name) && bytes.EqualFold(text[:len(name)], name)
}

// codeTagLength returns the length of the opening tag at the start of text, or
// 0. "<?php" needs a space behind it; otherwise it is "<?" and a name.
func codeTagLength(text []byte) int {
	const long = "<?php"
	switch {
	case codePrefix(text, []byte(long)) && (len(text) == len(long) || bytes.IndexByte([]byte(" \t\r\n"), text[len(long)]) >= 0):
		return len(long)
	case bytes.HasPrefix(text, []byte("<?=")), bytes.HasPrefix(text, []byte("<%=")):
		return len("<?=")
	case bytes.HasPrefix(text, []byte("<?")), bytes.HasPrefix(text, []byte("<%")):
		return len("<?")
	}
	return 0
}

// accepts reports whether an opening tag starts code.
func (t codeTags) accepts(tag []byte) bool {
	switch {
	case tag[1] == '%':
		return t.asp
	case len(tag) > 2:
		return t.php
	}
	return t.short
}

// codeResult is the outcome of a step of the scan.
type codeResult int

const (
	codeContinues codeResult = iota
	codeCloses               // the closing tag or the end of the content
	codeInvalid              // certainly a syntax error
	codeUnclear              // syntax the scan does not follow
)

// codeScan walks the code parts of content for one interpreter.
type codeScan struct {
	content []byte
	tags    codeTags
	at      int
	// open holds the brackets that are still open, also across tags. A quote
	// stands for the bracket of an expression inside that kind of string.
	open []byte
}

// compiles reports whether there is code and no certain syntax error.
func (s *codeScan) compiles(tags []codeTag) bool {
	found := false
	for _, tag := range tags {
		if tag.start < s.at || !s.tags.accepts(s.content[tag.start:tag.end]) {
			continue
		}
		found, s.at = true, tag.end
		if codeXML.Match(s.content[s.at:min(len(s.content), s.at+64)]) {
			return false
		}
		result := codeContinues
		for result == codeContinues {
			result = s.step()
		}
		if result != codeCloses {
			return result == codeUnclear
		}
	}
	return found && len(s.open) == 0
}

// step reads one token.
func (s *codeScan) step() codeResult {
	if s.at >= len(s.content) {
		return codeCloses
	}
	if s.closing(s.at) {
		s.at += 2
		return codeCloses
	}
	rest := s.content[s.at:]
	switch c := rest[0]; c {
	case '\'', '"', '`':
		s.at++
		return s.quoted(c)
	case '_':
		if codePrefix(rest, codeHalt) {
			return codeUnclear
		}
	case '(', '[', '{':
		s.open = append(s.open, c)
	case ')', ']', '}':
		return s.closeBracket(c)
	case '#', '/', '<':
		return s.comment(rest)
	}
	s.at++
	return codeContinues
}

// closing reports whether a closing tag starts at a position.
func (s *codeScan) closing(at int) bool {
	if at+1 >= len(s.content) || s.content[at+1] != '>' {
		return false
	}
	return s.content[at] == '?' || s.content[at] == '%' && s.tags.asp
}

// closeBracket takes a closing bracket. The one that ends an expression inside
// a string leads back into that string.
func (s *codeScan) closeBracket(bracket byte) codeResult {
	if len(s.open) == 0 {
		return codeInvalid
	}
	last := s.open[len(s.open)-1]
	s.open = s.open[:len(s.open)-1]
	s.at++
	switch {
	case bracket == '}' && (last == '"' || last == '`'):
		return s.quoted(last)
	case last == '(' && bracket == ')', last == '[' && bracket == ']', last == '{' && bracket == '}':
		return codeContinues
	}
	return codeInvalid
}

// quoted skips the rest of a string, or up to an expression inside it.
func (s *codeScan) quoted(quote byte) codeResult {
	for ; s.at < len(s.content); s.at++ {
		switch c := s.content[s.at]; {
		case c == '\\':
			s.at++
		case c == quote:
			s.at++
			return codeContinues
		case quote != '\'' && (bytes.HasPrefix(s.content[s.at:], []byte("{$")) || bytes.HasPrefix(s.content[s.at:], []byte("${"))):
			s.open = append(s.open, quote)
			s.at += 2
			return codeContinues
		}
	}
	return codeInvalid
}

// comment skips a comment, or one character when none starts here. PHP 8 reads
// "#[" as an attribute and older versions as a comment; "<<<" starts a string
// with its own end marker.
func (s *codeScan) comment(rest []byte) codeResult {
	switch {
	case bytes.HasPrefix(rest, []byte("#[")), bytes.HasPrefix(rest, []byte("<<<")):
		return codeUnclear
	case bytes.HasPrefix(rest, []byte("/*")):
		end := bytes.Index(rest[2:], []byte("*/"))
		if end < 0 {
			s.at = len(s.content)
			return codeContinues
		}
		s.at += end + 4
		return codeContinues
	case rest[0] == '#', bytes.HasPrefix(rest, []byte("//")):
		for s.at < len(s.content) && s.content[s.at] != '\n' && s.content[s.at] != '\r' && !s.closing(s.at) {
			s.at++
		}
		return codeContinues
	}
	s.at++
	return codeContinues
}
