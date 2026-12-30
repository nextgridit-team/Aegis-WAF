package app

import (
	"fmt"
	"sort"
	"testing"
)

// TestWebsocketCommandNameScan pins the command-name share of the cheap first
// check: names from the rule set's own lists at command positions send the
// message to the full engine — including version-numbered spellings of a
// name — while ordinary chat that merely begins with an everyday word stays
// cheap.
func TestWebsocketCommandNameScan(t *testing.T) {
	suspicious := []string{
		"netstat -ant", "printenv", "Netstat -ant", "PrintEnv",
		"gzip -d", "readelf /bin/ls", "docker-compose up",
		"status\nnetstat -ant", "x && printenv",
		`{"msg":"printenv"}`, `{"msg":"netstat -ant"}`, `{"a":"ls"}`,
		"time -x", "; time ls", `{"msg":"time -x"}`, "diff -u a b",
		"python3.11", "perl5.38", "gcc-12", `{"msg":"python3.11"}`,
	}
	for _, message := range suspicious {
		if !websocketMessageSuspicious([]byte(message)) {
			t.Errorf("%q not suspicious", message)
		}
	}
	clean := []string{
		"hello everyone, how are you today",
		"Yes I did", "Sort of, yes", "Nice one thanks", "Diff the two versions",
		"time", "time.", "time-slot conflict", "top10 tips",
		`{"msg":"time to go"}`, `{"status":"done"}`,
		"see netstat output", "he said time flies", "printenv.",
	}
	for _, message := range clean {
		if websocketMessageSuspicious([]byte(message)) {
			t.Errorf("%q unexpectedly suspicious", message)
		}
	}
}

// websocketGlueTailExceptions are the rule-set command names whose
// engine-matched glued spellings stay cheap: the rule set matches the name
// with letters, or a bare dot, glued directly behind it, and a shell finds
// no program in such a spelling — the letters change the program the shell
// would look for, and every spelling a shell would still run as the
// command (quotes, escapes, expansions, a line continuation) carries a mark
// byte the first check already reacts to, which
// TestWebsocketCommandNameSplicedSpellingScan pins. The list is static, so
// a rule-set update that makes another name glue-match fails
// TestWebsocketCommandNameRuleDataCoverage and is re-decided here.
var websocketGlueTailExceptions = map[string]bool{
	"addgroup": true, "ansible": true, "apparmor_": true, "arjdisp": true,
	"audit2allow": true, "audit2why": true, "auditctl": true, "aureport": true,
	"aurepot": true, "ausearch": true, "avcstat": true, "base32": true,
	"basenc": true, "bsdcat": true, "bsdiff": true, "bsdtar": true,
	"bunzip2": true, "busybox": true, "bzdiff": true, "bzegrep": true,
	"bzfgrep": true, "bzgrep": true, "bzip2recover": true, "bzless": true,
	"bzmore": true, "cargo-audit": true, "cargo-miri": true, "cargo-watch": true,
	"checkmodule": true, "checkpolicy": true, "chef-": true, "chgpasswd": true,
	"chpass": true, "clang++": true, "clippy-driver": true, "cobcrun": true,
	"coproc": true, "e2fsck": true, "fdmount": true, "fdumount": true,
	"filetest": true, "findcon": true, "fping6": true, "ftpstats": true,
	"ftpwho": true, "genhomedircon": true, "getcap": true, "getenforce": true,
	"getsebool": true, "groupmod": true, "gunzip": true, "indexcon": true,
	"ippeveprinter": true, "ippfind": true, "ipptool": true, "lessecho": true,
	"lessfile": true, "lesspipe": true, "lftpget": true, "losetup": true,
	"lsb_release": true, "lwp-download": true, "lz4cat": true, "lzdiff": true,
	"lzegrep": true, "lzfgrep": true, "lzgrep": true, "lzless": true,
	"lzmadec": true, "lzmainfo": true, "lzmore": true, "matchpathcon": true,
	"mkfifo": true, "mktemp": true, "mlocate": true, "mysqladmin": true,
	"mysqldump": true, "mysqldumpslow": true, "mysqlhotcopy": true, "mysqlshow": true,
	"nc.openbsd": true, "nc.traditional": true, "netcat": true, "netkit-ftp": true,
	"netplan": true, "netstat": true, "onintr": true, "pdb2mb": true,
	"pdb3.": true, "piconv": true, "pkexec": true, "policygentool": true,
	"printenv": true, "ptardiff": true, "ptargrep": true, "py3versions": true,
	"python2": true, "python3": true, "pyversions": true, "realpath": true,
	"replcon": true, "restorecon": true, "restorecon_xattr": true, "restorecond": true,
	"rmuser": true, "run_init": true, "runcon": true, "rust-analyzer": true,
	"rust-gdb": true, "rust-lldb": true, "rustdoc": true, "rustfmt": true,
	"rustup": true, "sealert": true, "seaudit-report": true, "sechecker": true,
	"secilc": true, "sediff": true, "seinfo": true, "selinuxconlist": true,
	"selinuxdefcon": true, "selinuxenabled": true, "semanage": true, "semodule": true,
	"semodule_": true, "sepolicy": true, "sesearch": true, "sestatus": true,
	"setcap": true, "setenforce": true, "setenv": true, "setfiles": true,
	"setsebool": true, "setsid": true, "sh.distrib": true, "sudo_": true,
	"sudoedit": true, "sudoreplay": true, "svnadmin": true, "svnauthz": true,
	"svnbench": true, "svndumpfilter": true, "svnfsfs": true, "svnlook": true,
	"svnmucc": true, "svnrdump": true, "svnserve": true, "svnsync": true,
	"svnversion": true, "sysctl": true, "tcping": true, "tcptraceroute": true,
	"telnet": true, "togglesebool": true, "traceroute": true, "traceroute6": true,
	"unlzma": true, "unpigz": true, "unzstd": true, "useradd": true,
	"userdel": true, "usermod": true, "visudo": true, "whoami": true,
	"xzdiff": true, "xzegrep": true, "xzfgrep": true, "xzgrep": true,
	"xzless": true, "xzmore": true, "zegrep": true, "zfgrep": true,
	"zipcloak": true, "zipcmp": true, "zipdetails": true, "zipgrep": true,
	"zipinfo": true, "zipmerge": true, "zipnote": true, "zipsplit": true,
	"ziptool": true, "zmodload": true, "zstdcat": true, "zstdgrep": true,
	"zstdless": true, "zstdmt": true,
}

// TestWebsocketCommandNameSplicedSpellingScan pins the other side of the
// glued-spelling rule: a spelling a shell would still run as the listed
// command — the name split by a quoted run, an escaped letter, an
// expansion, a command substitution, a backtick run or a line continuation —
// always carries one of the mark bytes, so the cheap first check sends
// every such spelling to the full engine for every name in the rule data.
func TestWebsocketCommandNameSplicedSpellingScan(t *testing.T) {
	set, err := bundledSignatureSet()
	if err != nil {
		t.Fatal(err)
	}
	names := sentenceTimeShellNames(set.Files)
	if len(names) == 0 {
		t.Fatal("bundled rule set command name lists are empty")
	}
	splices := []func(name string) string{
		func(name string) string { return name[:len(name)/2] + `"` + name[len(name)/2:] + `"` },
		func(name string) string { return name[:len(name)/2] + `'` + name[len(name)/2:] + `'` },
		func(name string) string { return name[:len(name)/2] + `""` + name[len(name)/2:] },
		func(name string) string { return name[:len(name)/2] + `\` + name[len(name)/2:] },
		func(name string) string { return name[:len(name)/2] + `${x}` + name[len(name)/2:] },
		func(name string) string { return name[:len(name)/2] + `$(x)` + name[len(name)/2:] },
		func(name string) string { return name[:len(name)/2] + "`x`" + name[len(name)/2:] },
		func(name string) string { return name[:len(name)/2] + "\\\n" + name[len(name)/2:] },
	}
	for name := range names {
		for _, splice := range splices {
			message := splice(name)
			if !websocketMessageSuspicious([]byte(message)) {
				t.Errorf("spliced spelling of %q not suspicious: %q", name, message)
			}
		}
	}
}

// TestWebsocketCommandNameRuleDataCoverage compares both sides for every
// command name in the bundled rule set's own lists: a message the engine
// matches also passes the first check. The exceptions tables list, by name,
// the names whose engine-matched shapes stay clean, each with its reason, so
// a rule-set update that opens a new gap fails this test.
func TestWebsocketCommandNameRuleDataCoverage(t *testing.T) {
	inspector := websocketMeasureInspector(t)
	set, err := bundledSignatureSet()
	if err != nil {
		t.Fatal(err)
	}
	names := sentenceTimeShellNames(set.Files)
	if len(names) == 0 {
		t.Fatal("bundled rule set command name lists are empty")
	}
	exceptions := map[string]string{
		"diff": "everyday word: a message that begins with it and continues as prose is ordinary text, so only its option, separator and quoted-value shapes reach the full engine",
	}
	ordered := make([]string, 0, len(names))
	for name := range names {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	shapes := []struct {
		label string
		build func(name string) string
		glued bool
	}{
		{"bare", func(name string) string { return name }, false},
		{"option", func(name string) string { return name + " -x" }, false},
		{"argument", func(name string) string { return name + " z" }, false},
		{"newline", func(name string) string { return "x\n" + name }, false},
		{"glued letter", func(name string) string { return name + "x" }, true},
		{"glued tail", func(name string) string { return name + "suffix" }, true},
		{"trailing dot", func(name string) string { return name + "." }, true},
		{"glued JSON value", func(name string) string { return `{"msg":"` + name + `x"}` }, true},
		{"version", func(name string) string { return name + "3" }, false},
		{"dotted version", func(name string) string { return name + "3.11" }, false},
		{"version JSON value", func(name string) string { return `{"msg":"` + name + `3"}` }, false},
		{"spliced JSON value", func(name string) string {
			return `{"msg":"` + name[:len(name)/2] + `"` + name[len(name)/2:] + `"}`
		}, false},
	}
	gaps, covered, glueMatched := []string{}, map[string]bool{}, map[string]bool{}
	for _, name := range ordered {
		for _, shape := range shapes {
			message := shape.build(name)
			outcome := inspector.inspect([]byte(message))
			if outcome.unavailable || outcome.limited {
				t.Fatalf("inspection bound hit on %q: %+v", message, outcome)
			}
			flagged := websocketMessageSuspicious([]byte(message))
			if outcome.matched && flagged {
				covered[name] = true
				continue
			}
			if !outcome.matched || flagged {
				continue
			}
			if shape.glued && websocketGlueTailExceptions[name] {
				glueMatched[name] = true
				continue
			}
			if _, ok := exceptions[name]; ok {
				continue
			}
			gaps = append(gaps, fmt.Sprintf("%s (%s shape)", name, shape.label))
		}
	}
	if len(gaps) > 0 {
		t.Errorf("engine-matched command names the first check passes clean: %v", gaps)
	}
	for name := range exceptions {
		if _, ok := names[name]; !ok {
			t.Errorf("exception %q is not in the rule data anymore", name)
			continue
		}
		if !covered[name] {
			t.Errorf("exception %q is stale: no engine-matched shape reaches the full engine", name)
		}
	}
	for name := range websocketGlueTailExceptions {
		if _, ok := names[name]; !ok {
			t.Errorf("glued-tail exception %q is not in the rule data anymore", name)
			continue
		}
		if !covered[name] {
			t.Errorf("glued-tail exception %q is stale: no engine-matched shape reaches the full engine", name)
		}
		if !glueMatched[name] {
			t.Errorf("glued-tail exception %q is stale: no engine-matched glued spelling stays clean", name)
		}
	}
}
