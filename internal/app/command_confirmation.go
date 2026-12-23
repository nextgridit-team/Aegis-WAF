package app

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Command mentions (issue #325), part of prose confirmation. CRS 932120 looks
// for "powershell" and the names of its commands anywhere in an argument, so
// every text that mentions PowerShell or a "new-item page" was refused.
//
// A mention runs only as the first word of a command, or behind a program that
// starts others. The text is split at every character that a shell or a script
// reads as the start of a command. The rule's weight on an argument is not
// counted when no part of any value begins with a listed command. Quotes are
// tried both as removed and as separators; escapes, variables and options end
// the confirmation, since they can hide or start a command.

// powershellRule is CRS's rule for PowerShell command names.
const powershellRule = 932120

// commandMaxBytes bounds the values considered; longer ones always count.
const commandMaxBytes = 64 << 10

// commandAssignments bounds the "=" in one part of a text.
const commandAssignments = 8

var (
	// commandVerbNoun matches the names 932120 lists besides PowerShell, and
	// other words of the same form. A test compares it with the rule set in use.
	commandVerbNoun = regexp.MustCompile(`(?:add|checkpoint|clear|compare|complete|compress|connect|convert|convertfrom|convertto|copy|debug|disable|disconnect|enable|enter|exit|expand|export|find|foreach|format|get|group|import|install|invoke|join|limit|measure|move|new|out|pop|protect|publish|push|read|receive|register|remove|rename|reset|resolve|restart|restore|resume|save|select|send|set|show|sort|split|start|stop|suspend|switch|tee|test|trace|unblock|undo|uninstall|unprotect|unregister|update|use|wait|where|write)-(?:[a-z][a-z0-9]{3,}|acl|csv|hex|job|xml)`)
	// commandEscape finds what can hide a separator or a name: escapes for
	// shells, strings, URLs and HTML, variables and control characters.
	commandEscape = regexp.MustCompile(`[\\^\x00-\x08\x0b\x0c\x0e-\x1f\x7f\x{85}\x{2028}\x{2029}]|%[0-9a-z~*]|\$[^\s\d]|&(?:#|newline)`)
	// commandBullet is the mark of a list item. No program has such a name.
	commandBullet = regexp.MustCompile(`(?m)^[ \t]*[*•–-][ \t]+`)
	// commandHeading is PowerShell as a word at the start of a text that no
	// shell runs: followed by a colon, as part of a longer word, or in a list.
	commandHeading = regexp.MustCompile(`^powershell(?::(?:\s|$)|-[\p{L}]{4,}|,\s+\p{L})`)
	// commandLabel is PowerShell and at most a version number.
	commandLabel = regexp.MustCompile(`^powershell(?:\s+\d[\d.]*)?$`)
	// commandOption is an option of a program.
	commandOption = regexp.MustCompile(`^(?:-{1,2}|(?:\S*cmd(?:\.exe)?)?/)[a-z]`)
	commandWord   = regexp.MustCompile(`[\p{L}\p{N}]`)
	// commandCondition is a condition behind "if" in a batch file.
	commandCondition = regexp.MustCompile(`^(?:not\s+)?(?:exist|defined|errorlevel|cmdextversion)\b|\s(?:equ|neq|lss|leq|gtr|geq)\s`)
)

// commandStarters run another program that may stand anywhere behind them.
// Programs that need an option for that, such as cmd /c, end at commandOption.
var commandStarters = markupSet(`sudo doas su runas env nohup setsid timeout xargs busybox stdbuf ionice chroot ssh
	psexec winrs docker podman kubectl forfiles wmic schtasks iex icm saps system popen passthru shell_exec proc_open
	xp_cmdshell subprocess gsudo pkexec gosu su-exec systemd-run flock parallel strace ltrace taskset chrt unshare
	nsenter fakeroot proot sshpass proxychains torsocks unbuffer rlwrap valgrind tini dumb-init`)

// commandPrefixes run the program directly behind them. Many are ordinary
// words, so they count only when nothing else stands in between.
var commandPrefixes = markupSet(`start call time nice watch command exec eval do then else while until if not spawn run
	shell builtin trap coproc conhost wsl pwsh cmd explorer wt`)

// commandJoiners join a program name to the next word in ordinary text, as in
// "Docker and PowerShell". A program would take them as its argument.
var commandJoiners = markupSet("and or und oder et ou y o e en og och")

// onlyMentionsCommands reports whether at least one value mentions a listed
// command and no value could run one.
func onlyMentionsCommands(values []string) bool {
	found := false
	for _, value := range values {
		if len(value) > commandMaxBytes || !utf8.ValidString(value) {
			return false
		}
		text := strings.ToLower(strings.Map(narrowRune, value))
		if commandEscape.MatchString(text) {
			return false
		}
		joined := strings.Map(func(r rune) rune {
			if isQuote(r) {
				return -1
			}
			return r
		}, text)
		if !mentionsCommand(joined) {
			continue
		}
		found = true
		if commandLabel.MatchString(strings.Trim(text, " ")) {
			continue
		}
		if runsCommand(joined) || runsCommand(text) {
			return false
		}
	}
	return found
}

// mentionsCommand reports whether a text in lower case holds a listed name.
func mentionsCommand(text string) bool {
	return strings.Contains(text, "powershell") || strings.Contains(text, "-") && commandVerbNoun.MatchString(text)
}

// narrowRune maps the full-width forms of ASCII characters to ASCII, as some
// programs do.
func narrowRune(r rune) rune {
	if r >= '\uff01' && r <= '\uff5e' {
		return r - 0xfee0
	}
	return r
}

func isQuote(r rune) bool { return r == '"' || r == '\'' }

// commandText is a text that is read part by part, between its separators.
type commandText struct {
	rest     string
	before   byte // the separator in front of rest, or 0
	word     bool // the last part was not empty
	redirect bool // rest begins with the target of a redirection
}

// next returns the next part and whether it is the content of brackets behind
// a word, as in "scripts (PowerShell)".
func (t *commandText) next() (part string, bracket bool) {
	end := strings.IndexAny(t.rest, ";&|\r\n(){}[]<>`\"'")
	if end < 0 {
		part, t.rest = t.rest, ""
		return strings.TrimSpace(part), false
	}
	part = strings.TrimSpace(t.rest[:end])
	bracket = t.before == '(' && t.word && t.rest[end] == ')'
	t.before, t.rest, t.word = t.rest[end], t.rest[end+1:], part != ""
	// The target may stand behind another sign, as in ">&2" and ">|file".
	t.redirect = t.before == '<' || t.before == '>' || t.redirect && part == ""
	return part, bracket
}

// runsCommand reports whether a listed command could run in one of the parts
// between the separators of the text.
func runsCommand(text string) bool {
	parts := commandText{rest: commandBullet.ReplaceAllString(text, "item ")}
	for parts.rest != "" {
		redirect := parts.redirect
		part, bracket := parts.next()
		if !mentionsCommand(part) || bracket && commandLabel.MatchString(part) {
			continue
		}
		starts := []string{part}
		if target := strings.IndexFunc(part, unicode.IsSpace); redirect && target > 0 {
			starts = append(starts, part[target:])
		}
		// An assignment can hold a command, or stand in front of one.
		values := strings.Split(part, "=")
		if len(values) > commandAssignments {
			return true
		}
		for i := range values[1:] {
			starts = append(starts, strings.Join(values[i+1:], "="))
		}
		if slices.ContainsFunc(starts, partRunsCommand) {
			return true
		}
	}
	return false
}

// partRunsCommand reports whether a part without separators mentions a listed
// command where it could run: as its first word or behind a starter.
func partRunsCommand(part string) bool {
	if !mentionsCommand(part) || strings.HasPrefix(part, "powershell") && commandHeading.MatchString(part) {
		return false
	}
	words := strings.Fields(part)
	if slices.ContainsFunc(words, isOption) {
		return true
	}
	// Prefixes leave open what runs; any other word is the program, and the
	// mention only its argument.
	for !mentionsCommand(words[0]) {
		word, name := words[0], programName(words[0])
		words = words[1:]
		if commandStarters[name] {
			return !commandJoiners[words[0]]
		}
		if name == "if" && commandCondition.MatchString(strings.Join(words, " ")) {
			return true
		}
		if !isPrefix(word, name) {
			return false
		}
	}
	return true
}

// isOption reports whether a word is an option, such as -enc or cmd/c.
func isOption(word string) bool {
	return strings.ContainsAny(word, "-/") && commandOption.MatchString(word)
}

// isPrefix reports whether the program may still follow behind a word: signs,
// an assignment or a prefix.
func isPrefix(word, name string) bool {
	return !commandWord.MatchString(word) || strings.Contains(word, "=") || commandPrefixes[name]
}

// programName is the name of a program without signs around it, its directory
// and extension.
func programName(word string) string {
	word = word[strings.LastIndexByte(word, '/')+1:]
	return strings.TrimSuffix(strings.Trim(word, "@!?%+.,:=#"), ".exe")
}
