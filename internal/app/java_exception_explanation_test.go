package app

import (
	"slices"
	"sort"
	"testing"
)

func javaWithTrace(value string) string {
	return value + "\n\tat com.example.shop.OrderService.validate(OrderService.java:87)\n\tat java.base/java.lang.Thread.run(Thread.java:1583)"
}

func javaCastExplanations() []string {
	return []string{
		"java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader 'bootstrap')",
		"java.lang.ClassCastException: class java.lang.String cannot be cast to class java.lang.Integer (java.lang.Integer and java.lang.String are in module java.base of loader 'bootstrap')",
		"java.lang.ClassCastException: class com.example.Cart cannot be cast to class com.example.Order (com.example.Cart and com.example.Order are in unnamed module of loader 'app')",
		"java.lang.ClassCastException: class com.example.Cart cannot be cast to class com.example.Order (com.example.Cart and com.example.Order are in unnamed module of loader org.example.Loader @5c647e05)",
		"java.lang.ClassCastException: class com.example.Cart cannot be cast to class com.example.Order (com.example.Cart and com.example.Order are in unnamed module of loader org.example.Loader@5c647e05)",
		"java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader org.example.Loader @1a2b3c4d)",
		"java.lang.ClassCastException: class java.lang.Integer cannot be cast to class com.example.Cart (java.lang.Integer is in module java.base of loader 'bootstrap'; com.example.Cart is in unnamed module of loader org.example.Loader @1b6d3586)",
		"java.lang.ClassCastException: class java.lang.Integer cannot be cast to class com.example.Cart (com.example.Cart is in unnamed module of loader org.example.Loader @1b6d3586; java.lang.Integer is in module java.base of loader 'bootstrap')",
		"java.lang.ClassCastException: class java.util.logging.Logger cannot be cast to class java.lang.String (java.util.logging.Logger is in module java.logging of loader 'platform'; java.lang.String is in module java.base of loader 'bootstrap')",
		"java.lang.ClassCastException: class java.lang.Integer cannot be cast to class com.example.Cart (java.lang.Integer is in module com.example.app of loader org.example.Loader @1a2b3c4d; com.example.Cart is in unnamed module of loader org.example.Loader @1a2b3c4d)",
		"java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader jdk.internal.loader.ClassLoaders$AppClassLoader @18b4aac2)",
		"java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer is in module java.base of loader jdk.internal.loader.ClassLoaders$PlatformClassLoader @1b6d3586; java.lang.String is in module java.base of loader 'bootstrap')",
		"java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base@17.0.1 of loader 'bootstrap')",
		"java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer is in module java.base@9-ea of loader 'bootstrap'; java.lang.String is in module java.base@9-ea of loader 'bootstrap')",
		"java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader [Lcom.example.Loader; @1a2b3c4d)",
	}
}

func javaBadCastExplanations() map[string]string {
	return map[string]string{
		"extra words in bracket": "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader 'bootstrap' extra)",
		"unrelated bracket text": "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (see the manual)",
		"code in first class":    "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer.valueOf(1) and java.lang.String are in module java.base of loader 'bootstrap')",
		"code in second class":   "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String.class are in module java.base of loader 'bootstrap')",
		"code in module":         "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer is in module java.base.getRuntime().exec() of loader 'bootstrap'; java.lang.String is in module java.base of loader 'bootstrap')",
		"code in loader":         "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer is in module java.base of loader com.example.Loader.getClass(); java.lang.String is in module java.base of loader 'bootstrap')",
		"code in hash":           "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer is in module java.base of loader org.example.Loader @1b6d.value('x'); java.lang.String is in module java.base of loader 'bootstrap')",
		"missing hash":           "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer is in module java.base of loader 'bootstrap'; java.lang.String is in unnamed module of loader org.example.Loader)",
		"other loader name":      "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader 'other')",
		"loader without hash":    "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader org.example.Loader)",
		"class mismatch":         "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.Integer are in module java.base of loader 'bootstrap')",
		"dangling clause":        "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer is in module java.base of loader 'bootstrap';)",
		"code after bracket":     "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader 'bootstrap') ${7}",
		"text after bracket":     "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader 'bootstrap') extra",
		"old style bracket":      "java.lang.ClassCastException: java.lang.String cannot be cast to java.lang.Integer (java.lang.String and java.lang.Integer are in module java.base of loader 'bootstrap')",
		"code in cast class":     "java.lang.ClassCastException: class java.lang.Integer.valueOf(1) cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader 'bootstrap')",
		"other exception":        "java.lang.IllegalStateException: java.lang.String (see the manual)",
		"listed type bracket":    "java.lang.NullPointerException: java.lang.String (see the manual)",
		"listed module name":     "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.lang.reflect of loader 'bootstrap')",
		"listed module version":  "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.nio.file@9.0 of loader 'bootstrap')",
		"listed version class":   "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base@java.lang.String of loader 'bootstrap')",
		"listed version suffix":  "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base@1.0-java.lang.String of loader 'bootstrap')",
		"listed version dotted":  "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base@17.0.1.java.lang.String of loader 'bootstrap')",
		"listed loader array":    "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader [Ljava.lang.String; @1a2b3c4d)",
		"listed loader nested":   "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader [[Ljava.lang.reflect; @1a2b3c4d)",
		"listed loader name":     "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in module java.base of loader javax.naming.InitialContext @1a2b3c4d)",
		"listed loader word":     "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer is in module java.base of loader classLoader @1a2b3c4d; java.lang.String is in module java.base of loader 'bootstrap')",
		"listed split module":    "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer is in module sun.reflect of loader 'bootstrap'; java.lang.String is in module java.base of loader 'bootstrap')",
	}
}

func TestJavaCastExplanationMessages(t *testing.T) {
	t.Parallel()
	names := bundledJavaClasses(t)
	for _, value := range javaCastExplanations() {
		if !onlyJavaExceptions(names, []string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
		if !onlyJavaExceptions(names, []string{javaWithTrace(value)}) {
			t.Errorf("not confirmed with stack trace: %q", value)
		}
	}
	for name, value := range javaBadCastExplanations() {
		if onlyJavaExceptions(names, []string{value}) {
			t.Errorf("%s: confirmed %q", name, value)
		}
		if onlyJavaExceptions(names, []string{javaWithTrace(value)}) {
			t.Errorf("%s: confirmed with stack trace %q", name, value)
		}
		if onlyJavaExceptions(names, []string{javaCrashNull, value}) || onlyJavaExceptions(names, []string{value, javaCrashNull}) {
			t.Errorf("%s: confirmed beside a crash report", name)
		}
	}
}

func javaBracketProseMessages() []string {
	return []string{
		"java.lang.NullPointerException: java.lang.String returned Null (see the report)",
		"java.lang.NullPointerException: java.lang.String result Order (see the report)",
	}
}

func javaBracketClassMessages() map[string]string {
	return map[string]string{
		"listed name bracket": "java.lang.NullPointerException: java.lang.String (see the report)",
		"listed name spaced":  "java.lang.NullPointerException: java.lang.String       (see the report)",
		"dotted name bracket": "java.lang.NullPointerException: java.lang.String expected for com.example.Cart (see the report)",
		"dotted name spaced":  "java.lang.NullPointerException: java.lang.String expected for com.example.Cart       (see the report)",
		"dotted name square":  "java.lang.NullPointerException: java.lang.String expected for com.example.Cart       [see the report]",
		"dotted name brace":   "java.lang.NullPointerException: java.lang.String expected for com.example.Cart {see the report}",
	}
}

func TestJavaMessageClassBrackets(t *testing.T) {
	t.Parallel()
	names := bundledJavaClasses(t)
	for _, value := range javaBracketProseMessages() {
		if !onlyJavaExceptions(names, []string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	for name, value := range javaBracketClassMessages() {
		if onlyJavaExceptions(names, []string{value}) {
			t.Errorf("%s: confirmed %q", name, value)
		}
		if onlyJavaExceptions(names, []string{javaCrashNull, value}) || onlyJavaExceptions(names, []string{value, javaCrashNull}) {
			t.Errorf("%s: confirmed beside a crash report", name)
		}
	}
}

func TestJavaMessageClassBracketsThroughEngine(t *testing.T) {
	t.Parallel()
	a, runtime, options := javaPackRuntime(t, nil)
	offApp, offRuntime, offOptions := javaPackRuntime(t, func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	for _, value := range javaBracketProseMessages() {
		for surface, request := range javaSurfaces(value) {
			if result, blocked := markupInspect(a, runtime, options, request()); blocked || !slices.Equal(result.ProseWaived, []int{javaClassRule}) || !slices.Contains(result.RuleIDs, javaClassRule) {
				t.Errorf("%q %s: blocked=%v waived=%v ids=%v", value, surface, blocked, result.ProseWaived, result.RuleIDs)
			}
			if result, blocked := markupInspect(offApp, offRuntime, offOptions, request()); !blocked || !slices.Contains(result.RuleIDs, javaClassRule) {
				t.Errorf("%q %s: the default behaviour must refuse it: blocked=%v ids=%v", value, surface, blocked, result.RuleIDs)
			}
		}
	}
	for name, value := range javaBracketClassMessages() {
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

// javaSurfaceNames lists the request surfaces javaSurfaces builds, sorted so
// a rotation sample can cover every one of them.
func javaSurfaceNames(value string) []string {
	names := make([]string, 0, len(javaSurfaces(value)))
	for name := range javaSurfaces(value) {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// javaBadCastExplanationNames lists the bad-cast cases, sorted by name.
func javaBadCastExplanationNames() []string {
	bad := javaBadCastExplanations()
	names := make([]string, 0, len(bad))
	for name := range bad {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// TestJavaCastExplanationsThroughEngine drives the cast explanations through
// every request surface, with and without a stack trace, in both the
// confirmation-on and confirmation-off policies. That complete cross product
// runs without the race detector; the race job runs a fixed rotation that
// still holds every explanation, every bad-cast case, every surface and both
// trace variants at least once.
func TestJavaCastExplanationsThroughEngine(t *testing.T) {
	t.Parallel()
	a, runtime, options := javaPackRuntime(t, nil)
	offApp, offRuntime, offOptions := javaPackRuntime(t, func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	values := javaCastExplanations()
	bad := javaBadCastExplanations()
	surfaces := javaSurfaceNames(values[0])
	if raceDetectorEnabled {
		for i, value := range values {
			full := value
			if i%2 == 1 {
				full = javaWithTrace(value)
			}
			surface := surfaces[i%len(surfaces)]
			request := javaSurfaces(full)[surface]
			if result, blocked := markupInspect(a, runtime, options, request()); blocked || !slices.Equal(result.ProseWaived, []int{javaClassRule}) || !slices.Contains(result.RuleIDs, javaClassRule) {
				t.Errorf("%q %s: blocked=%v waived=%v ids=%v", full, surface, blocked, result.ProseWaived, result.RuleIDs)
			}
			if result, blocked := markupInspect(offApp, offRuntime, offOptions, request()); !blocked || !slices.Contains(result.RuleIDs, javaClassRule) {
				t.Errorf("%q %s: the default behaviour must refuse it: blocked=%v ids=%v", full, surface, blocked, result.RuleIDs)
			}
		}
		for i, name := range javaBadCastExplanationNames() {
			value := bad[name]
			full := value
			if i%2 == 1 {
				full = javaWithTrace(value)
			}
			surface := surfaces[i%len(surfaces)]
			request := javaSurfaces(full)[surface]
			offResult, offBlocked := markupInspect(offApp, offRuntime, offOptions, request())
			if !offBlocked || !slices.Contains(offResult.RuleIDs, javaClassRule) {
				t.Errorf("%s %s: the default behaviour must refuse it: blocked=%v ids=%v", name, surface, offBlocked, offResult.RuleIDs)
			}
			result, blocked := markupInspect(a, runtime, options, request())
			if !blocked || !slices.Contains(result.RuleIDs, javaClassRule) || slices.Contains(result.ProseWaived, javaClassRule) {
				t.Errorf("%s %s: passed or waived 944130: blocked=%v ids=%v waived=%v", name, surface, blocked, result.RuleIDs, result.ProseWaived)
			}
		}
		return
	}
	for _, value := range values {
		for _, full := range []string{value, javaWithTrace(value)} {
			for surface, request := range javaSurfaces(full) {
				if result, blocked := markupInspect(a, runtime, options, request()); blocked || !slices.Equal(result.ProseWaived, []int{javaClassRule}) || !slices.Contains(result.RuleIDs, javaClassRule) {
					t.Errorf("%q %s: blocked=%v waived=%v ids=%v", full, surface, blocked, result.ProseWaived, result.RuleIDs)
				}
				if result, blocked := markupInspect(offApp, offRuntime, offOptions, request()); !blocked || !slices.Contains(result.RuleIDs, javaClassRule) {
					t.Errorf("%q %s: the default behaviour must refuse it: blocked=%v ids=%v", full, surface, blocked, result.RuleIDs)
				}
			}
		}
	}
	for name, value := range bad {
		for _, full := range []string{value, javaWithTrace(value)} {
			for surface, request := range javaSurfaces(full) {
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
}
