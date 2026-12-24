package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

const fileMention = "The build stops because package.json is missing."

func bundledFileMentions(tb testing.TB) func(...string) bool {
	tb.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		tb.Fatal(e)
	}
	names := listedFileNames(set.Files)
	if len(names) == 0 {
		tb.Fatal("the list of 930120 was not found in the rule set")
	}
	return func(values ...string) bool { return onlyMentionsFiles(names, values) }
}

func TestFileMentions(t *testing.T) {
	t.Parallel()
	mentions := bundledFileMentions(t)
	for _, value := range []string{
		fileMention, "Edit config.yml please", "in web.config", "Fix package.json", "package.json is missing", "tsconfig.json's comma", "Please open `package.json`, then “config.yml”.", "Set it in `src/config.json`.",
		"It is in src/app/config.json now", "Die Datei config.yml fehlt. Grüße aus Köln", "Steps\r\n1. Open config.yml\r\n2) Edit .gitignore\r\n- package.json\r\n\r\nThe web.config stays", "The settings (config.ini) are read once",
		"Look & see; the config.yml is new", "I use <b>bold</b>\nThe config.yml is new", "The settings: \"config.xml\"", "- \"config.xml\" is new\n", "A c++ file and config.yml",
	} {
		if !mentions(value) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !mentions(fileMention, "Hello") || mentions() {
		t.Error("wrong verdict on several values or on none")
	}
	if half := fileMention + strings.Repeat(" a", mentionMaxBytes/4); !mentions(half) || mentions(half, half) {
		t.Error("the size is not bounded over all values")
	}
}

func TestFileAccessCounts(t *testing.T) {
	t.Parallel()
	mentions := bundledFileMentions(t)
	for name, value := range map[string]string{
		"name": "config.yml", "names": "config.yml web.config", "number": "1 config.yml", "one letter": "a config.yml", "quoted": "'config.yml'", "directory": "app/config.yml",
		"absolute path": "please read /etc/passwd", "relative path": "please read etc/passwd", "path with dot": "please read etc/./passwd", "path with slashes": "please read etc//passwd", "space in path": "please read etc /passwd", "dot at a directory": "please read etc./passwd", "parent": "please read x/../config.yml", "plus in path": "please read etc+/passwd",
		"home": "please read ~/.bashrc", "absolute name": "please read /app/config.yml", "backslash": "please read app\\config.yml", "stream": "please read config.yml:x", "URL": "please read file://app/config.yml", "key and value": "please read file=config.yml",
		"escape": "please read config%2eyml", "%u form": "please read config%u002eyml", "NUL": "please read config.yml\x00", "invalid UTF-8": "please read config.yml\xff", "wide stop": "please read config．yml", "shortened stop": "please read configĮyml", "shortened slash": "please read etcįpasswd", "no-break space": "please read\u00a0/etc/passwd",
		"command": "cat config.yml now", "capital": "Type web.config now", "quotes in the command": "c'a't config.yml now", "quoted command": "'cat' config.yml now", "command after a mark": "- cat config.yml now", "unknown command": "bsdcat config.yml", "version in the command": "python3.11 config.py now", "option": "report -f config.yml", "long option": "report --config config.yml", "command with path": "/bin/cat config.yml now",
		"line": "report\nbsdcat config.yml", "CR": "report\rbsdcat config.yml", "semicolon": "report; bsdcat config.yml", "pipe": "report | bsdcat config.yml", "and": "report && bsdcat config.yml", "subshell": "report (bsdcat config.yml)", "runs its arguments": "report\nnot cat config.yml", "opens files": "report\nopen config.yml", "redirect": "report < config.yml", "output": "report > config.yml", "braces": "report {config.yml}", "variable": "report $config.yml", "backticks": "the `sort config.yml` text", "separator then a path command": "report\n./x config.yml",
		"function": "report load_file(\"config.yml\") now", "function with space": "report (\"config.yml\") now", "include": "include 'config.php' now", "import": "import x from \"config.json\"", "infile": "load data local infile 'my.cnf'", "infile later": "now data infile 'my.cnf'", "key before a quoted name": "report file: \"config.xml\"", "line with version in the command": "report\nconfig.py web.config", "key from": "now x from \"config.json\"", "quotes in a command with words": "c'a't the config.yml", "path in capitals": "please read ETC/PASSWD", "other parent": fileMention + " ../x", "other backslash": fileMention + " C:\\x", "other invalid UTF-8": fileMention + " \xff", "joined": "report 'config.php'.x", "too long": fileMention + strings.Repeat(" a", mentionMaxBytes/2),
	} {
		if mentions(value) {
			t.Errorf("%s: confirmed %q", name, value[:min(len(value), 200)])
		}
		if mentions(fileMention, value) || mentions(value, fileMention) {
			t.Errorf("%s: confirmed beside a text", name)
		}
	}
}

func TestListedFileNamesFailClosed(t *testing.T) {
	t.Parallel()
	for name, list := range map[string]string{"no list": "", "only comments": "# a\n\n", "short name": "package.json\nab\n"} {
		names := listedFileNames(signatureFS{fileNameList: []byte(list)})
		if len(names) != 0 || onlyMentionsFiles(names, []string{fileMention}) {
			t.Errorf("%s: confirmed with %d names", name, len(names))
		}
	}
	names := listedFileNames(signatureFS{fileNameList: []byte("# note\n  Read/ME  \n")})
	if !names.in("a read/me") || names.in("note") || names.in("read") {
		t.Errorf("the list was not read as the engine reads it: %v", names)
	}
}

func TestFileMentionPassesWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	message := "text=" + url.QueryEscape(fileMention)
	result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/messages", message))
	if blocked || !slices.Equal(result.ProseWaived, []int{fileNameRule}) || !slices.Contains(result.RuleIDs, fileNameRule) {
		t.Errorf("blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	for attack, more := range map[string]string{
		"second value": "&text=web.config", "other field": "&file=web.config", "name of a field": "&web.config=1", "command": url.QueryEscape("\r\ncat /etc/passwd"),
		"parent": url.QueryEscape(" ../../web.config"), "SQL keywords": url.QueryEscape("\nunion all select from users"), "SQL injection": url.QueryEscape(" ' union select a, b from c-- "),
	} {
		if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/messages", message+more)); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
}

func TestFileMentionCountsWhenOff(t *testing.T) {
	t.Parallel()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20, ProseConfirmation: "off"}
	runtime, _, e := compileManagedSignatures(set, options)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	a := &App{managedSlots: make(chan struct{}, 1)}
	if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/messages", "text="+url.QueryEscape(fileMention))); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func FuzzFileMentions(f *testing.F) {
	mentions := bundledFileMentions(f)
	for _, seed := range []string{fileMention, "a\n", "`", "\"", "(", "1.", "../"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		for _, attack := range []string{value + "\nbsdcat config.yml", value + ";bsdcat config.yml", value + " /etc/passwd", value + "../config.yml", "config.yml\nbsdcat config.yml " + value} {
			if mentions(attack) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkFileMentions(b *testing.B) {
	mentions := bundledFileMentions(b)
	fill := func(part string) string { return "Hi " + strings.Repeat(part, (mentionMaxBytes-3)/len(part)) }
	for name, value := range map[string]string{"mention": fileMention, "text": fill("The config.yml is new. "), "beginnings": fill("config"), "slashes": fill("a/"), "lines": fill("\n"), "backticks": fill("` "), "dots": fill("a."), "foreign": fill("ü ")} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				mentions(value)
			}
		})
	}
}
