package app

import (
	"encoding/json"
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
	javaCrashCaused  = "java.lang.NullPointerException: wrapper failure\n\tCaused by: java.io.IOException: No space left on device"
	javaCrashFrames  = "java.lang.NullPointerException: wrapper failure\n\tat java.net.Socket.connect(Socket.java:453)\n\tat java.io.ObjectInputStream.readObject(ObjectInputStream.java:355)\n\tat java.lang.Object.wait(Native Method)\n\tat java.lang.String.valueOf(Unknown Source)"
	javaCrashOOM     = "java.lang.OutOfMemoryError: Java heap space"
	javaCrashConnect = "java.net.ConnectException: Connection refused (Connection refused)"
	javaCrashTrace   = "java.lang.IllegalStateException: Order failed\n\tat com.example.shop.OrderService.submit(OrderService.java:42)\n\tat java.base/java.lang.Thread.run(Thread.java:1583)\nCaused by: java.io.IOException: Connection reset\n\tat java.io.BufferedInputStream.read(BufferedInputStream.java:1)\n\t... 12 more"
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
		javaCrashStack, javaCrashCaused, javaCrashFrames, javaCrashOOM, javaCrashConnect, javaCrashTrace,
		"java.lang.IllegalArgumentException: java.lang.Object expected for field customer",
		"java.net.SocketException: Broken pipe",
		"java.lang.ArrayIndexOutOfBoundsException: Index 4 out of bounds for length 2",
		"java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String",
		`Exception in thread "main" java.lang.ClassCastException: java.lang.String cannot be cast to java.lang.Integer`,
		"java.lang.NullPointerException: example failure\r\n\tat com.example.shop.OrderService.validate(OrderService.java:87)\r\n",
		"java.lang.NullPointerException: wrapper\n\tSuppressed: java.io.IOException: No space left on device",
		"java.lang.NullPointerException: java.lang.String expected",
		"java.lang.NullPointerException: wrapper\n\tat java.lang.String.indexOf(String.java:2210)",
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
		"serialized runtime":       "\xac\xed\x00\x05sr\x00\x11java.lang.Runtime\x00\x00\x00\x00",
		"serialized string":        "\xac\xed\x00\x05sr\x00\x10java.lang.String\x00\x00\x00\x00",
		"runtime exec":             `java.lang.NullPointerException: java.lang.Runtime.getRuntime().exec("id")`,
		"string getRuntime":        "java.lang.NullPointerException: java.lang.String value for getRuntime",
		"process builder":          "java.lang.ClassCastException: java.lang.String cannot be cast to java.lang.ProcessBuilder",
		"exec word":                "java.lang.IllegalStateException: java.lang.String exec failed",
		"uppercase runtime":        "java.lang.NullPointerException: java.lang.String RUNTIME",
		"class in message":         "java.lang.NullPointerException: javax.script.ScriptEngineManager",
		"extra line":               "java.lang.NullPointerException: example failure\njavax.script.ScriptEngineManager",
		"fake frame":               "java.lang.NullPointerException: example failure\n\tat javax.script.ScriptEngineManager.lookup(x)",
		"frame wrong file":         "java.lang.NullPointerException: example failure\n\tat javax.script.ScriptEngineManager.lookup(Other.java:1)",
		"gadget suffix message":    "java.lang.NullPointerException: javax.script.ScriptEngineManagerException",
		"gadget suffix frame":      "java.lang.NullPointerException: example failure\n\tat javax.script.ScriptEngineManagerException.lookup(ScriptEngineManagerException.java:1)",
		"gadget chain message":     "java.lang.NullPointerException: javax.script.ScriptEngineManager.getEngine",
		"listed suffix message":    "java.lang.NullPointerException: java.lang.StringException",
		"reflection frame":         "java.lang.NullPointerException: example failure\n\tat java.base/java.lang.reflect.Method.invoke(Method.java:580)",
		"reflection native":        "java.lang.NullPointerException: example failure\n\tat sun.reflect.NativeMethodAccessorImpl.invoke0(Native Method)",
		"call with arguments":      "java.lang.NullPointerException: java.lang.String.valueOf(1)",
		"invocation chain":         "java.lang.NullPointerException: java.lang.String.trim().length()",
		"quoted concat":            `java.lang.NullPointerException: java.lang.String "Run"+"time"`,
		"spaced concat":            "java.lang.NullPointerException: java.lang.String 'Run' + 'time'",
		"dollar opener":            "java.lang.NullPointerException: java.lang.String ${7}",
		"hash opener":              "java.lang.NullPointerException: java.lang.String #{7}",
		"percent opener":           "java.lang.NullPointerException: java.lang.String %{7}",
		"at opener":                "java.lang.NullPointerException: java.lang.String @{7}",
		"bracket opener":           "java.lang.NullPointerException: java.lang.String $[7]",
		"constructor":              `java.lang.NullPointerException: new java.lang.String("x")`,
		"assignment":               "java.lang.NullPointerException: java.lang.String value = 1",
		"class literal":            "java.lang.NullPointerException: java.lang.String.class",
		"method reference":         "java.lang.NullPointerException: java.lang.String::length",
		"literal member access":    `java.lang.NullPointerException: java.lang.String "x".getClass()`,
		"value receiver call":      "java.lang.NullPointerException: java.lang.String value.getClass()",
		"bare type bracket":        "java.lang.NullPointerException: java.lang.String[0]",
		"yaml gadget":              `!!javax.script.ScriptEngineManager [!!java.net.URLClassLoader [[!!java.net.URL ["http://example.com/x"]]]]`,
		"class alone":              "java.lang.String",
		"jndi class alone":         "javax.naming.InitialContext",
		"classloader message":      "java.lang.NullPointerException: java.lang.ClassLoader failed",
		"no colon":                 "java.lang.NullPointerException java.lang.String",
		"no message":               "java.lang.NullPointerException:  ",
		"not exception class":      "java.lang.String: payload",
		"payload after frame":      javaCrashStack + "\njava.lang.String",
		"bare carriage return":     "java.lang.NullPointerException: x\rjava.lang.Runtime",
		"control character":        "java.lang.NullPointerException: x\x01java.lang.String",
		"invalid UTF-8":            "java.lang.NullPointerException: \xff",
		"too long":                 "java.lang.NullPointerException: " + strings.Repeat("words ", javaExceptionMaxBytes/6),
		"valueof chain":            "java.lang.NullPointerException: java.lang.Integer.valueOf()",
		"quoted chain no invoke":   "java.lang.NullPointerException: 'int java.lang.String.length()'",
		"chain other exception":    "java.lang.ClassCastException: Attempt to invoke virtual method 'int java.lang.String.length()' on a null object reference",
		"chain ends getClass":      "java.lang.NullPointerException: Attempt to invoke virtual method 'int java.lang.String.getClass()' on a null object reference",
		"chain ends forName":       "java.lang.NullPointerException: Attempt to invoke virtual method 'int java.lang.String.forName()' on a null object reference",
		"chain ends valueOf":       "java.lang.NullPointerException: Attempt to invoke virtual method 'int java.lang.String.valueOf()' on a null object reference",
		"chain listed member":      "java.lang.ClassCastException: java.lang.String.javax.naming.InitialContext",
		"gadget suffix header":     "javax.script.ScriptEngineManagerException: example failure",
		"gadget error header":      "javax.script.ScriptEngineManagerError: example failure",
		"common suffix header":     "java.lang.StringException: example failure",
		"space new call":           "java.lang.NullPointerException: new  java.lang.String ('x')",
		"unicode space new":        "java.lang.NullPointerException: new\u3000java.lang.String('x')",
		"space T cast":             "java.lang.NullPointerException: T (java.lang.String) ['class']",
		"space bracket":            "java.lang.NullPointerException: java.lang.String ['valueOf']",
		"space dot getclass":       "java.lang.NullPointerException: java.lang.String | x .getClass ()",
		"space dot class":          "java.lang.NullPointerException: java.lang.String .class",
		"space call args":          "java.lang.NullPointerException: java.lang.String.valueOf\t(1)",
		"space member call":        "java.lang.NullPointerException: java.lang.String . length ()",
		"star opener":              "java.lang.NullPointerException: java.lang.String *{7}",
		"tilde opener":             "java.lang.NullPointerException: java.lang.String ~{7}",
		"double brace opener":      "java.lang.NullPointerException: java.lang.String {{7}}",
		"percent-brace opener":     "java.lang.NullPointerException: java.lang.String {%7%}",
		"jsp opener":               "java.lang.NullPointerException: java.lang.String <%7%>",
		"double bracket opener":    "java.lang.NullPointerException: java.lang.String [[7]]",
		"bracket paren opener":     "java.lang.NullPointerException: java.lang.String [(7)]",
		"bracket equals opener":    "java.lang.NullPointerException: java.lang.String [=7=]",
		"dollar bang opener":       "java.lang.NullPointerException: java.lang.String $!{7}",
		"hash-angle opener":        "java.lang.NullPointerException: java.lang.String <#7>",
		"at-angle opener":          "java.lang.NullPointerException: java.lang.String <@7>",
		"set opener":               "java.lang.NullPointerException: java.lang.String #set($x=1)",
		"jsp colon opener":         "java.lang.NullPointerException: java.lang.String <jsp:include>",
		"spaced opener":            "java.lang.NullPointerException: java.lang.String { {7} }",
		"spaced percent opener":    "java.lang.NullPointerException: java.lang.String < %7 %>",
		"spaced bracket opener":    "java.lang.NullPointerException: java.lang.String [ [7] ]",
		"fullwidth dollar opener":  "java.lang.NullPointerException: java.lang.String \uff04\uff5b7\uff5d",
		"fullwidth bracket opener": "java.lang.NullPointerException: java.lang.String \uff3b\uff3b7\uff3d\uff3d",
		"entity dollar opener":     "java.lang.NullPointerException: java.lang.String &#36;{7}",
		"hex entity opener":        "java.lang.NullPointerException: java.lang.String &#x24;{7}",
		"named entity opener":      "java.lang.NullPointerException: java.lang.String &dollar;{7}",
		"invisible opener":         "java.lang.NullPointerException: java.lang.String $\u200b{7}",
		"invisible opener brace":   "java.lang.NullPointerException: java.lang.String *{\u2060",
		"closed opener":            "java.lang.NullPointerException: java.lang.String % }",
		"closed bracket":           "java.lang.NullPointerException: java.lang.String ] ]",
		"import statement":         "java.lang.NullPointerException: import java.lang.String;",
		"plus expression":          "java.lang.NullPointerException: java.lang.String value+1",
		"spaced plus":              "java.lang.NullPointerException: java.lang.String 1 + 1",
		"safe navigation":          "java.lang.NullPointerException: java.lang.String?.getClass",
		"bang dot access":          "java.lang.NullPointerException: java.lang.String!.getClass",
		"bang type":                "java.lang.NullPointerException: !!java.lang.String",
		"at type key":              "java.lang.NullPointerException: @type java.lang.String",
		"ldap scheme":              "java.lang.NullPointerException: ldap:java.lang.String",
		"rmi scheme":               "java.lang.NullPointerException: rmi://example.com/java.lang.String",
		"jndi scheme":              "java.lang.NullPointerException: jndi:ldap://example.com/x java.lang.String",
		"getclass prose args":      "java.lang.NullPointerException: java.lang.String | x .getClass (y z)",
		"spaced scheme":            "java.lang.NullPointerException: ldap: java.lang.String",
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
		"exception=" + url.QueryEscape(javaCrashNull) + "&version=" + url.QueryEscape("5.2.0 (1180)"),
	} {
		if !onlyJavaBody(names, raw) {
			t.Errorf("not confirmed: %q", raw)
		}
	}
	for _, raw := range []string{
		"exception=" + url.QueryEscape("java.lang.String"),
		"exception=" + url.QueryEscape(javaCrashNull) + "&payload=" + url.QueryEscape("javax.script.ScriptEngineManager"),
		"exception=" + url.QueryEscape(javaCrashNull) + "&payload=" + url.QueryEscape("javax.script.ScriptEngineManagerException"),
		url.QueryEscape("javax.script.ScriptEngineManager") + "=" + url.QueryEscape(javaCrashNull),
		url.QueryEscape("java.lang.String") + "=" + url.QueryEscape(javaCrashNull),
		"exception=" + url.QueryEscape(`java.lang.NullPointerException: java.lang.Runtime.getRuntime().exec("id")`),
		"exception=" + url.QueryEscape("java.lang.NullPointerException: java.lang.String.valueOf(1)"),
		"exception=" + url.QueryEscape(javaCrashNull) + "&note=" + url.QueryEscape("${7}"),
		"exception=" + url.QueryEscape(javaCrashNull) + "&note=" + url.QueryEscape("java.lang.String.valueOf(1)"),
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

// javaPackRuntime builds the shipped pack runtime, with prose confirmation
// changed when mutate asks; with ProseConfirmation off it behaves as the
// default branch did for 944130.
func javaPackRuntime(t *testing.T, mutate func(*managedSignatureOptions)) (*App, *managedSignatureRuntime, managedSignatureOptions) {
	t.Helper()
	set, e := bundledSignatureSet()
	if e != nil {
		t.Fatal(e)
	}
	pack, count := bundledDetectionPack(t)
	if count == 0 {
		t.Fatal("shipped release carries no detection files")
	}
	options := managedSignatureOptions{SetID: set.ID, Mode: "block", DetectionPack: true, Paranoia: 1, Threshold: 5, BodyLimit: 1 << 20}
	if mutate != nil {
		mutate(&options)
	}
	runtime, validated, e := compilePackRuntime(t, set, options, pack)
	if e != nil {
		t.Fatal(e)
	}
	if closer, ok := runtime.WAF.(interface{ Close() error }); ok {
		t.Cleanup(func() { closer.Close() })
	}
	return &App{managedSlots: make(chan struct{}, 64)}, runtime, validated
}

func javaSurfaces(value string) map[string]func() *http.Request {
	return map[string]func() *http.Request{
		"query": func() *http.Request {
			return proseRequest("GET", "/search?q="+url.QueryEscape(value), "")
		},
		"form": func() *http.Request {
			return proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape(value))
		},
		"json": func() *http.Request {
			body, e := json.Marshal(map[string]string{"exception": value})
			if e != nil {
				return nil
			}
			return decodeRequest("POST", "/api/crashes", "application/json", string(body), nil)
		},
	}
}

func TestJavaExceptionPassesWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := javaPackRuntime(t, nil)
	offApp, offRuntime, offOptions := javaPackRuntime(t, func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	for _, value := range []string{javaCrashNull, javaCrashCast, javaCrashNumber, javaCrashMissing, javaCrashFrames, javaCrashTrace} {
		for surface, request := range javaSurfaces(value) {
			if result, blocked := markupInspect(a, runtime, options, request()); blocked || !slices.Equal(result.ProseWaived, []int{javaClassRule}) || !slices.Contains(result.RuleIDs, javaClassRule) {
				t.Errorf("%s %s: blocked=%v waived=%v ids=%v", value, surface, blocked, result.ProseWaived, result.RuleIDs)
			}
			if result, blocked := markupInspect(offApp, offRuntime, offOptions, request()); !blocked || !slices.Contains(result.RuleIDs, javaClassRule) {
				t.Errorf("%s %s: the default behaviour must refuse it: blocked=%v ids=%v", value, surface, blocked, result.RuleIDs)
			}
		}
	}
	if result, blocked := markupInspect(a, runtime, options, decodeRequest("POST", "/api/crashes", "application/json", `{"exception":"`+javaCrashCast+`"}`, nil)); blocked || !slices.Equal(result.ProseWaived, []int{javaClassRule}) {
		t.Errorf("plain json: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
	refused := map[string]string{
		"attack in another field": "javax.script.ScriptEngineManager",
		"runtime in message":      `java.lang.NullPointerException: java.lang.Runtime.getRuntime().exec("id")`,
		"class alone":             "java.lang.String",
		"gadget suffix message":   "java.lang.NullPointerException: javax.script.ScriptEngineManagerException",
		"fake frame":              "java.lang.NullPointerException: example failure\n\tat javax.script.ScriptEngineManager.lookup(x)",
		"reflection frame":        "java.lang.NullPointerException: example failure\n\tat java.base/java.lang.reflect.Method.invoke(Method.java:580)",
		"call with arguments":     "java.lang.NullPointerException: java.lang.String.valueOf(1)",
		"invocation chain":        "java.lang.NullPointerException: java.lang.String.trim().length()",
		"concatenation":           `java.lang.NullPointerException: java.lang.String "Run"+"time"`,
		"expression opener":       "java.lang.NullPointerException: java.lang.String ${7}",
		"constructor":             `java.lang.NullPointerException: new java.lang.String("x")`,
		"assignment":              "java.lang.NullPointerException: java.lang.String value = 1",
		"class literal":           "java.lang.NullPointerException: java.lang.String.class",
		"literal member access":   `java.lang.NullPointerException: java.lang.String "x".getClass()`,
		"value receiver call":     "java.lang.NullPointerException: java.lang.String value.getClass()",
		"bare type bracket":       "java.lang.NullPointerException: java.lang.String[0]",
		"space new call":          "java.lang.NullPointerException: new  java.lang.String ('x')",
		"space T cast":            "java.lang.NullPointerException: T (java.lang.String) ['class']",
		"space bracket":           "java.lang.NullPointerException: java.lang.String ['valueOf']",
		"space dot getclass":      "java.lang.NullPointerException: java.lang.String | x .getClass ()",
		"template opener":         "java.lang.NullPointerException: java.lang.String *{7}",
		"spaced opener":           "java.lang.NullPointerException: java.lang.String { {7} }",
		"fullwidth opener":        "java.lang.NullPointerException: java.lang.String \uff04\uff5b7\uff5d",
		"entity opener":           "java.lang.NullPointerException: java.lang.String &#36;{7}",
		"invisible opener":        "java.lang.NullPointerException: java.lang.String $\u200b{7}",
		"closed opener":           "java.lang.NullPointerException: java.lang.String % }",
		"import statement":        "java.lang.NullPointerException: import java.lang.String;",
		"plus expression":         "java.lang.NullPointerException: java.lang.String value+1",
		"safe navigation":         "java.lang.NullPointerException: java.lang.String?.getClass",
		"bang type":               "java.lang.NullPointerException: !!java.lang.String",
		"at type key":             "java.lang.NullPointerException: @type java.lang.String",
		"ldap scheme":             "java.lang.NullPointerException: ldap:java.lang.String",
		"valueof chain":           "java.lang.NullPointerException: java.lang.Integer.valueOf()",
		"quoted chain no invoke":  "java.lang.NullPointerException: 'int java.lang.String.length()'",
		"suffix header":           "javax.script.ScriptEngineManagerException: example failure",
		"common suffix header":    "java.lang.StringException: example failure",
		"chain member listed":     "java.lang.ClassCastException: java.lang.String.javax.naming.InitialContext",
		"chain ends getClass":     "java.lang.NullPointerException: Attempt to invoke virtual method 'int java.lang.String.getClass()' on a null object reference",
		"chain other exception":   "java.lang.ClassCastException: Attempt to invoke virtual method 'int java.lang.String.length()' on a null object reference",
		"chain ends forName":      "java.lang.NullPointerException: Attempt to invoke virtual method 'int java.lang.String.forName()' on a null object reference",
		"bang dot access":         "java.lang.NullPointerException: java.lang.String!.getClass",
		"tilde opener":            "java.lang.NullPointerException: java.lang.String ~{7}",
		"bracket equals opener":   "java.lang.NullPointerException: java.lang.String [=7=]",
		"jsp colon opener":        "java.lang.NullPointerException: java.lang.String <jsp:include>",
		"hex entity opener":       "java.lang.NullPointerException: java.lang.String &#x24;{7}",
		"unicode space new":       "java.lang.NullPointerException: new\u3000java.lang.String('x')",
	}
	for name, value := range refused {
		for surface, request := range javaSurfaces(value) {
			offResult, offBlocked := markupInspect(offApp, offRuntime, offOptions, request())
			if !offBlocked || !slices.Contains(offResult.RuleIDs, javaClassRule) {
				t.Errorf("%s %s: the default behaviour must refuse it: blocked=%v ids=%v", name, surface, offBlocked, offResult.RuleIDs)
			}
			result, blocked := markupInspect(a, runtime, options, request())
			if !blocked || !slices.Contains(result.RuleIDs, javaClassRule) || slices.Contains(result.ProseWaived, javaClassRule) {
				t.Errorf("%s %s: passed or waived 944130: blocked=%v ids=%v waived=%v", name, surface, blocked, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

func TestJavaExceptionOtherFieldsAndMetadata(t *testing.T) {
	t.Parallel()
	a, runtime, options := javaPackRuntime(t, nil)
	offApp, offRuntime, offOptions := javaPackRuntime(t, func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	requests := map[string]*http.Request{
		"form metadata": proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape(javaCrashNull)+"&app=com.example.shop&version="+url.QueryEscape("5.2.0 (1180)")),
		"query report":  proseRequest("GET", "/search?q="+url.QueryEscape(javaCrashCast), ""),
	}
	for name, request := range requests {
		if result, blocked := markupInspect(a, runtime, options, request); blocked || !slices.Contains(result.ProseWaived, javaClassRule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	refused := map[string]*http.Request{
		"form code metadata":   proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape(javaCrashNull)+"&note="+url.QueryEscape("${7}")),
		"form call metadata":   proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape(javaCrashNull)+"&note="+url.QueryEscape("java.lang.String.valueOf(1)")),
		"form attack field":    proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape(javaCrashNull)+"&payload="+url.QueryEscape("javax.script.ScriptEngineManager")),
		"query second value":   proseRequest("GET", "/search?q="+url.QueryEscape(javaCrashNull)+"&q="+url.QueryEscape("java.lang.String.valueOf(1)"), ""),
		"query attack field":   proseRequest("GET", "/search?q="+url.QueryEscape(javaCrashNull)+"&p="+url.QueryEscape("javax.script.ScriptEngineManager"), ""),
		"json attack field":    decodeRequest("POST", "/api/crashes", "application/json", `{"exception":"`+javaCrashNull+`","payload":"javax.script.ScriptEngineManager"}`, nil),
		"json listed metadata": decodeRequest("POST", "/api/crashes", "application/json", `{"exception":"`+javaCrashNull+`","app":"java.lang.String"}`, nil),
		"form new opener":      proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape(javaCrashNull)+"&note="+url.QueryEscape("value *{7}")),
		"form import metadata": proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape(javaCrashNull)+"&note="+url.QueryEscape("import x;")),
		"form plus metadata":   proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape(javaCrashNull)+"&note="+url.QueryEscape("value+1")),
		"form safe nav meta":   proseRequest("POST", "/api/crashes", "exception="+url.QueryEscape(javaCrashNull)+"&note="+url.QueryEscape("value ?.size")),
	}
	for name, request := range refused {
		if result, blocked := markupInspect(a, runtime, options, request); !blocked || !slices.Contains(result.RuleIDs, javaClassRule) {
			t.Errorf("%s: passed: blocked=%v ids=%v waived=%v", name, blocked, result.RuleIDs, result.ProseWaived)
		}
	}
	if result, blocked := markupInspect(offApp, offRuntime, offOptions, requests["form metadata"]); !blocked || !slices.Contains(result.RuleIDs, javaClassRule) {
		t.Errorf("form metadata: the default behaviour must refuse it: blocked=%v ids=%v", blocked, result.RuleIDs)
	}
	offRequest := decodeRequest("POST", "/api/crashes", "application/json", `{"exception":"`+javaCrashCast+`"}`, nil)
	if result, blocked := markupInspect(a, runtime, options, offRequest); blocked || !slices.Contains(result.ProseWaived, javaClassRule) {
		t.Errorf("json report: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
	jsonMetadata := decodeRequest("POST", "/api/crashes", "application/json", `{"app":"com.example.shop","version":"5.2.0","exception":"`+javaCrashNull+`"}`, nil)
	if result, blocked := markupInspect(a, runtime, options, jsonMetadata); blocked || !slices.Contains(result.ProseWaived, javaClassRule) {
		t.Errorf("json metadata: blocked=%v waived=%v ids=%v", blocked, result.ProseWaived, result.RuleIDs)
	}
	if result, blocked := markupInspect(offApp, offRuntime, offOptions, jsonMetadata); !blocked || !slices.Contains(result.RuleIDs, javaClassRule) {
		t.Errorf("json metadata: the default behaviour must refuse it: blocked=%v ids=%v", blocked, result.RuleIDs)
	}
}

func TestJavaExceptionKeptMessages(t *testing.T) {
	t.Parallel()
	a, runtime, options := javaPackRuntime(t, nil)
	for name, value := range map[string]string{
		"class cast":    javaCrashCast,
		"null":          javaCrashNull,
		"number":        javaCrashNumber,
		"out of memory": javaCrashOOM,
		"array bounds":  "java.lang.ArrayIndexOutOfBoundsException: Index 4 out of bounds for length 2",
		"connect":       javaCrashConnect,
		"stack trace":   javaCrashTrace,
	} {
		for surface, request := range javaSurfaces(value) {
			result, blocked := markupInspect(a, runtime, options, request())
			if blocked {
				t.Errorf("%s %s: blocked with ids=%v", name, surface, result.RuleIDs)
			}
			if slices.Contains(result.RuleIDs, javaClassRule) && !slices.Contains(result.ProseWaived, javaClassRule) {
				t.Errorf("%s %s: 944130 kept its weight: ids=%v waived=%v", name, surface, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

func FuzzJavaExceptions(f *testing.F) {
	names := bundledJavaClasses(f)
	for _, seed := range []string{javaCrashNull, javaCrashCast, javaCrashFrames, javaCrashTrace, "java.lang.NullPointerException: ", "java.lang.Runtime", "\xac\xed\x00\x05", "java.lang.String", "java.lang.NullPointerException: java.lang.String ${7}", "java.lang.NullPointerException: T (java.lang.String) ['class']", "java.lang.NullPointerException: java.lang.String *{7}", "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader 'bootstrap')"} {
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
			value + "\n\tat javax.script.ScriptEngineManagerException.lookup(ScriptEngineManagerException.java:1)",
			value + "\n!!javax.script.ScriptEngineManager",
			value + " java.lang.String.valueOf(1)",
			value + " java.lang.String ${7}",
			value + " java.lang.String 'Run'+'time'",
			value + " java.lang.String.class",
			"java.lang.String " + value,
			value + " java.lang.String ()",
			value + " java.lang.String ['valueOf']",
			value + " java.lang.String *{7}",
			value + " java.lang.String { {7} }",
			value + " java.lang.String \uff04\uff5b7\uff5d",
			value + " java.lang.String &#36;{7}",
			value + " java.lang.String $\u200b{7}",
			value + " java.lang.String % }",
			value + " import java.lang.String;",
			value + " java.lang.String value+1",
			value + " java.lang.String ?.getClass",
			value + " !!java.lang.String",
			value + " @type java.lang.String",
			value + " ldap:java.lang.String",
			value + " java.lang.String (see the manual)",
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
		"code":   fill("java.lang.NullPointerException: ", "java.lang.String ${7} ", "done"),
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
