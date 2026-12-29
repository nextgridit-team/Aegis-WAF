package app

import (
	"slices"
	"testing"
)

// javaCastIdentifierMessages holds cast explanations whose module name,
// module version or loader class name carries a real JVM spelling inside a
// longer identifier.
func javaCastIdentifierMessages() []string {
	javaCast := "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in "
	return []string{
		javaCast + "module java.base@17.0.2+8 of loader 'bootstrap')",
		javaCast + "module com.example.app of loader 'bootstrap')",
		javaCast + "module java.base of loader jdk.internal.loader.ClassLoaders$AppClassLoader @18b4aac2)",
		javaCast + "module java.base of loader jdk.internal.loader.ClassLoaders$PlatformClassLoader @1b6d3586)",
		javaCast + "module java.base of loader [Ljdk.internal.loader.ClassLoaders$AppClassLoader; @18b4aac2)",
		javaCast + "module java.base of loader java.net.URLClassLoader @5c647e05)",
		javaCast + "module java.base of loader [Ljava.net.URLClassLoader; @5c647e05)",
		"java.lang.ClassCastException: class com.example.PluginA cannot be cast to class com.example.PluginB (com.example.PluginA and com.example.PluginB are in unnamed module of loader java.net.URLClassLoader @5c647e05)",
	}
}

// javaBadCastIdentifierMessages holds cast explanations whose module name,
// module version or loader class name holds a listed name inside a longer
// identifier or as a whole segment.
func javaBadCastIdentifierMessages() map[string]string {
	javaCast := "java.lang.ClassCastException: class java.lang.Integer cannot be cast to class java.lang.String (java.lang.Integer and java.lang.String are in "
	return map[string]string{
		"module word":           javaCast + "module xjava.lang.Stringx of loader 'bootstrap')",
		"module dotted word":    javaCast + "module x.java.lang.String.x of loader 'bootstrap')",
		"module package word":   javaCast + "module xorg.apache.struts2x of loader 'bootstrap')",
		"module single word":    javaCast + "module xognlcontextx of loader 'bootstrap')",
		"module single package": javaCast + "module xjavassistx of loader 'bootstrap')",
		"module single class":   javaCast + "module xpropertyutilsbeanx of loader 'bootstrap')",
		"module camel word":     javaCast + "module xclassLoaderx of loader 'bootstrap')",
		"module segment word":   javaCast + "module javassist.tools of loader 'bootstrap')",
		"version word":          javaCast + "module java.base@xjava.lang.Stringx of loader 'bootstrap')",
		"version dotted word":   javaCast + "module java.base@17.0.1.java.lang.Stringx of loader 'bootstrap')",
		"version single word":   javaCast + "module java.base@xognlutilx of loader 'bootstrap')",
		"version camel word":    javaCast + "module java.base@xclassLoaderx of loader 'bootstrap')",
		"loader word":           javaCast + "module java.base of loader xjava.lang.Stringx @1a2b3c4d)",
		"loader package word":   javaCast + "module java.base of loader com.example.org.apache.commons.Loader @1a2b3c4d)",
		"loader array word":     javaCast + "module java.base of loader [Ljava.lang.Stringx; @1a2b3c4d)",
		"loader array extra l":  javaCast + "module java.base of loader [LLjava.lang.String; @1a2b3c4d)",
		"loader array element":  javaCast + "module java.base of loader [Lxjava.lang.Stringx; @1a2b3c4d)",
		"loader jdk glue":       javaCast + "module java.base of loader xjava.net.URLClassLoaderx @1a2b3c4d)",
		"loader jdk array":      javaCast + "module java.base of loader [Lxjava.net.URLClassLoaderx; @1a2b3c4d)",
		"loader single word":    javaCast + "module java.base of loader xognlutilx @1a2b3c4d)",
		"loader camel word":     javaCast + "module java.base of loader xclassLoaderx @1a2b3c4d)",
		"loader camel upper":    javaCast + "module java.base of loader xClassLoaderx @1a2b3c4d)",
		"loader camel plural":   javaCast + "module java.base of loader com.example.MyClassLoaders @1a2b3c4d)",
		"loader camel array":    javaCast + "module java.base of loader [Lcom.example.MyClassLoaders; @1a2b3c4d)",
		"loader array camel":    javaCast + "module java.base of loader [LxclassLoaderx; @1a2b3c4d)",
		"loader segment word":   javaCast + "module java.base of loader javassist.Loader @1a2b3c4d)",
		"loader jdk pair glue":  javaCast + "module java.base of loader xjdk.internal.loader.ClassLoaders$AppClassLoaderx @1a2b3c4d)",
	}
}

func TestJavaCastExplanationIdentifiers(t *testing.T) {
	t.Parallel()
	names := bundledJavaClasses(t)
	for _, value := range javaCastIdentifierMessages() {
		if !onlyJavaExceptions(names, []string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
		if !onlyJavaExceptions(names, []string{javaWithTrace(value)}) {
			t.Errorf("not confirmed with stack trace: %q", value)
		}
	}
	for name, value := range javaBadCastIdentifierMessages() {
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

func TestJavaCastExplanationIdentifiersThroughEngine(t *testing.T) {
	t.Parallel()
	a, runtime, options := javaPackRuntime(t, nil)
	offApp, offRuntime, offOptions := javaPackRuntime(t, func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	for _, value := range javaCastIdentifierMessages() {
		for surface, request := range javaSurfaces(value) {
			if result, blocked := markupInspect(a, runtime, options, request()); blocked || !slices.Equal(result.ProseWaived, []int{javaClassRule}) || !slices.Contains(result.RuleIDs, javaClassRule) {
				t.Errorf("%q %s: blocked=%v waived=%v ids=%v", value, surface, blocked, result.ProseWaived, result.RuleIDs)
			}
			if result, blocked := markupInspect(offApp, offRuntime, offOptions, request()); !blocked || !slices.Contains(result.RuleIDs, javaClassRule) {
				t.Errorf("%q %s: the default behaviour must refuse it: blocked=%v ids=%v", value, surface, blocked, result.RuleIDs)
			}
		}
	}
	for name, value := range javaBadCastIdentifierMessages() {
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
