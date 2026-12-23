package app

import (
	"regexp"
	"strings"
)

// Link and attribute values (issue #338), part of sentence confirmation
// (sentence_confirmation.go). CRS 932235 also looks for command names after
// "=", so links with type=file or utm_source=post and tags with class="column"
// were refused.
//
// In a link a plain parameter value is part of the address, and behind "&" a
// shell reads name=value as an assignment. In a tag a plain attribute value is
// part of a word. Neither starts a command, so these values are replaced by
// the neutral word before the rule's pattern runs again. Names, separators,
// paths, substitutions and all text around links and tags stay as they are.

var (
	// linkQuery is a web link up to the end of its query and fragment.
	linkQuery = regexp.MustCompile(`https?://[\w.-]+(?::\d{1,5})?(?:/[\w./~%+@:,=-]*)?\?[\w.~%+@:,=&;/?#-]*`)
	// linkParameter is a parameter with a plain value. In HTML the "&" in
	// front of it is written as "&amp;".
	linkParameter = regexp.MustCompile(`^((?:amp;)?[A-Za-z_][\w.-]*=)[A-Za-z0-9][\w.+,:@~-]*$`)
	// attributePlain is an attribute value of words and simple punctuation.
	attributePlain = regexp.MustCompile(`^[\w .,:!?-]+$`)
)

// neutralQuery replaces the plain parameter values in the query of a link.
func neutralQuery(link string) string {
	link, fragment, marked := strings.Cut(link, "#")
	address, query, found := strings.Cut(link, "?")
	if found {
		parameters := strings.Split(query, "&")
		for i, parameter := range parameters {
			parameters[i] = linkParameter.ReplaceAllString(parameter, "${1}"+sentenceWord)
		}
		link = address + "?" + strings.Join(parameters, "&")
	}
	if marked {
		link += "#" + fragment
	}
	return link
}

// neutralAttributes replaces the plain attribute values of one tag.
func neutralAttributes(tag string) string {
	return markupAttribute.ReplaceAllStringFunc(tag, func(attribute string) string {
		name, quoted, _ := strings.Cut(attribute, "=")
		quote, value := quoted[:1], quoted[1:len(quoted)-1]
		if attributePlain.MatchString(value) {
			value = sentenceWord
		} else if strings.EqualFold(name, "href") {
			value = neutralQuery(value)
		}
		return name + "=" + quote + value + quote
	})
}

// neutralLinks replaces the plain values in links and in the tags that markup
// confirmation allows. Other tags stay as they are.
func neutralLinks(value string) string {
	var text strings.Builder
	for {
		start := strings.IndexByte(value, '<')
		if start < 0 {
			break
		}
		text.WriteString(value[:start])
		value = value[start:]
		length := markupToken(value)
		if length == 0 {
			text.WriteByte('<')
			value = value[1:]
			continue
		}
		text.WriteString(neutralAttributes(value[:length]))
		value = value[length:]
	}
	text.WriteString(value)
	return linkQuery.ReplaceAllStringFunc(text.String(), neutralQuery)
}
