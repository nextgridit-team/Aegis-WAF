package app

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

const (
	javaCrashNull    = "java.lang.NullPointerException: Attempt to invoke virtual method 'int java.lang.String.length()' on a null object reference"
	javaCrashIO      = "java.io.IOException: No space left on device"
	javaCrashSocket  = "java.net.SocketTimeoutException: Read timed out after 30000ms"
	javaCrashCast    = "java.lang.ClassCastException: java.lang.String cannot be cast to java.lang.Integer"
	javaCrashNumber  = `java.lang.NumberFormatException: For input string: "12a"`
	javaCrashMissing = "java.io.FileNotFoundException: /var/data/report.csv (No such file or directory)"
	javaCrashStack   = "java.lang.NullPointerException: Cannot invoke \"String.length()\" because \"name\" is null\n\tat com.example.shop.OrderService.validate(OrderService.java:87)\n\tat java.base/java.lang.Thread.run(Thread.java:1583)"
)

func bundledJavaClasses(tb testing.TB) javaClassIndex {
	tb.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		tb.Fatal(e)
	}
	names := listedJavaClasses(set.Files)
	if len(names) == 0 {
		tb.Fatal("the list of 944130 was not found in the rule set")
	}
	return names
}

func TestJavaExceptions(t *testing.T) {
	t.Parallel()
	names := bundledJavaClasses(t)
	for _, value := range []string{
		javaCrashNull, javaCrashIO, javaCrashSocket, javaCrashCast, javaCrashNumber, javaCrashMissing,
		javaCrashStack, "java.lang.IllegalArgumentException: java.lang.Object expected for field customer",
		"java.net.SocketException: Broken pipe",
		"java.lang.ArrayIndexOutOfBoundsException: Index 4 out of bounds for length 2",
		`Exception in thread "main" java.lang.ClassCastException: java.lang.String cannot be cast to java.lang.Integer`,
		"java.lang.NullPointerException: example failure\r\n\tat com.example.shop.OrderService.validate(OrderService.java:87)\r\n",
	} {
		if !onlyJavaExceptions(names, []string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !onlyJavaExceptions(names, []string{javaCrashNull, javaCrashCast}) || onlyJavaExceptions(names, nil) {
		t.Error("wrong verdict on several values or on none")
	}
	big := "java.lang.NullPointerException: " + strings.Repeat("words ", javaExceptionMaxBytes/6)
	if onlyJavaExceptions(names, []string{big}) || onlyJavaExceptions(names, []string{big[:javaExceptionMaxBytes/2+1], big[:javaExceptionMaxBytes/2+1]}) {
		t.Error("the size is not bounded over all values")
	}
}

func TestJavaExceptionAttacks(t *testing.T) {
	t.Parallel()
	names := bundledJavaClasses(t)
	for name, value := range map[string]string{
		"serialized runtime":   "\xac\xed\x00\x05sr\x00\x11java.lang.Runtime\x00\x00\x00\x00",
		"serialized string":    "\xac\xed\x00\x05sr\x00\x10java.lang.String\x00\x00\x00\x00",
		"runtime exec":         `java.lang.NullPointerException: java.lang.Runtime.getRuntime().exec("id")`,
		"string getRuntime":    "java.lang.NullPointerException: java.lang.String value for getRuntime",
		"process builder":      "java.lang.ClassCastException: java.lang.String cannot be cast to java.lang.ProcessBuilder",
		"exec word":            "java.lang.IllegalStateException: java.lang.String exec failed",
		"uppercase runtime":    "java.lang.NullPointerException: java.lang.String RUNTIME",
		"class in message":     "java.lang.NullPointerException: javax.script.ScriptEngineManager",
		"extra line":           "java.lang.NullPointerException: example failure\njavax.script.ScriptEngineManager",
		"fake frame":           "java.lang.NullPointerException: example failure\n\tat javax.script.ScriptEngineManager.lookup(x)",
		"yaml gadget":          `!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL ["http://example.com/x"]]]]`,
		"class alone":          "java.lang.String",
		"jndi class alone":     "javax.naming.InitialContext",
		"classloader message":  "java.lang.NullPointerException: java.lang.ClassLoader failed",
		"no colon":             "java.lang.NullPointerException java.lang.String",
		"no message":           "java.lang.NullPointerException:  ",
		"not exception class":  "java.lang.String: payload",
		"payload after frame":  javaCrashStack + "\njava.lang.String",
		"bare carriage return": "java.lang.NullPointerException: x\rjava.lang.Runtime",
		"control character":    "java.lang.NullPointerException: x\x01java.lang.String",
		"invalid UTF-8":        "java.lang.NullPointerException: \xff",
		"too long":             "java.lang.NullPointerException: " + strings.Repeat("words ", javaExceptionMaxBytes/6),
	} {
		if onlyJavaExceptions(names, []string{value}) {
			t.Errorf("%s: confirmed %q", name, value)
		}
		if onlyJavaExceptions(names, []string{javaCrashNull, value}) || onlyJavaExceptions(names, []string{value, javaCrashNull}) {
			t.Errorf("%s: confirmed beside a crash report", name)
		}
	}
}

func TestJavaBody(t *testing.T) {
	t.Parallel()
	names := bundledJavaClasses(t)
	for _, raw := range []string{
		javaCrashNull,
		"exception=" + url.QueryEscape(javaCrashNull),
		"exception=" + url.QueryEscape(javaCrashNull) + "&app=com.example.shop",
		"exception=" + url.QueryEscape(javaCrashCast) + "&exception=" + url.QueryEscape(javaCrashNumber),
	} {
		if !onlyJavaBody(names, raw) {
			t.Errorf("not confirmed: %q", raw)
		}
	}
	for _, raw := range []string{
		"exception=" + url.QueryEscape("java.lang.String"),
		"exception=" + url.QueryEscape(javaCrashNull) + "&payload=" + url.QueryEscape("javax.script.ScriptEngineManager"),
		url.QueryEscape("javax.script.ScriptEngineManager") + "=" + url.QueryEscape(javaCrashNull),
		url.QueryEscape("java.lang.String") + "=" + url.QueryEscape(javaCrashNull),
		"exception=" + url.QueryEscape(`java.lang.NullPointerException: java.lang.Runtime.getRuntime().exec("id")`),
		"exception=" + url.QueryEscape(javaCrashNull) + "&getRuntime=1",
		"exception=" + url.QueryEscape(javaCrashNull) + "&broken",
	} {
		if onlyJavaBody(names, raw) {
			t.Errorf("confirmed %q", raw)
		}
	}
}

func TestListedJavaClassesFailClosed(t *testing.T) {
	t.Parallel()
	for name, list := range map[string]string{"no list": "", "only comments": "# a\n\n", "short name": "java.lang.Runtime\nab\n"} {
		names := listedJavaClasses(signatureFS{javaClassList: []byte(list)})
		if len(names) != 0 || onlyJavaExceptions(names, []string{javaCrashNull}) {
			t.Errorf("%s: confirmed with %d names", name, len(names))
		}
	}
	names := listedJavaClasses(signatureFS{javaClassList: []byte("# note\n  JAVA.LANG.String  \n")})
	if len(names) == 0 || !onlyJavaExceptions(names, []string{"java.lang.NullPointerException: java.lang.String"}) {
		t.Errorf("the list was not read as the engine reads it: %v", names)
	}
}

func TestJavaExceptionPassesWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	requests := map[string]func() *http.Request{
		"form": func() *http.Request {
			return proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape(javaCrashNull))
		},
		"json": func() *http.Request {
			return decodeRequest("POST", "/api/crashes", "application/json", `{"exception":"`+javaCrashCast+`"}`, nil)
		},
	}
	for name, request := range requests {
		result, blocked := markupInspect(a, runtime, options, request())
		if blocked || !slices.Equal(result.ProseWaived, []int{javaClassRule}) || !slices.Contains(result.RuleIDs, javaClassRule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	for name, request := range map[string]func() *http.Request{
		"attack in another field": func() *http.Request {
			return proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape(javaCrashNull)+"&payload="+url.QueryEscape("javax.script.ScriptEngineManager"))
		},
		"runtime in message": func() *http.Request {
			return proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape(`java.lang.NullPointerException: java.lang.Runtime.getRuntime().exec("id")`))
		},
		"class alone": func() *http.Request {
			return proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape("java.lang.String"))
		},
		"json gadget beside report": func() *http.Request {
			return decodeRequest("POST", "/api/crashes", "application/json", `{"exception":"`+javaCrashCast+`","config":"!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL [\"http://example.com/x\"]]]]"}`, nil)
		},
	} {
		if result, blocked := markupInspect(a, runtime, options, request()); !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", name, result.RuleIDs, result.ProseWaived)
		}
	}
	offApp, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := markupInspect(offApp, off, offOptions, requests["form"]()); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

func FuzzJavaExceptions(f *testing.F) {
	names := bundledJavaClasses(f)
	for _, seed := range []string{javaCrashNull, javaCrashCast, "java.lang.NullPointerException: ", "java.lang.Runtime", "\xac\xed\x00\x05", "java.lang.String"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		if onlyJavaExceptions(names, []string{value}) {
			if javaControl(strings.ReplaceAll(value, "\r\n", "\n")) || strings.ContainsRune(value, '\r') || !utf8.ValidString(value) || len(value) > javaExceptionMaxBytes {
				t.Fatalf("confirmed invalid value %q", value)
			}
			if javaAttackToken(asciiLower(value)) {
				t.Fatalf("confirmed value with an execution token %q", value)
			}
		}
		for _, attack := range []string{
			value + "\njava.lang.Runtime",
			value + " java.lang.Runtime",
			value + "\n\tat javax.script.ScriptEngineManager.lookup(x)",
			value + "\n!!javax.script.ScriptEngineManager",
			"java.lang.String " + value,
		} {
			if onlyJavaExceptions(names, []string{attack}) {
				t.Fatalf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkJavaExceptions(b *testing.B) {
	names := bundledJavaClasses(b)
	fill := func(start, part, end string) string {
		return start + strings.Repeat(part, (javaExceptionMaxBytes-len(start)-len(end))/len(part)) + end
	}
	for name, value := range map[string]string{
		"null pointer": javaCrashNull, "class cast": javaCrashCast, "stack trace": javaCrashStack,
		"listed": fill("java.lang.NullPointerException: ", "java.lang.String ", "done"),
		"reject": fill("java.lang.NullPointerException: ", "java.lang.Runtime ", "done"),
		"words":  fill("java.lang.NullPointerException: ", "words ", "done"),
		"frames": fill("java.lang.NullPointerException: x\n", "\tat java.base/java.lang.Thread.run(Thread.java:1583)\n", ""),
		"serial": fill("\xac\xed\x00\x05sr\x00\x11", "java.lang.String ", ""),
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				onlyJavaExceptions(names, []string{value})
			}
		})
	}
}
