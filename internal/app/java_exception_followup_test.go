package app

import (
	"slices"
	"testing"
)

func javaReflectionFrameCases() []string {
	return []string{
		"java.lang.NullPointerException: example failure\n\tat java.base/java.lang.reflect.Method.invoke(Method.java:580)",
		"java.lang.NullPointerException: example failure\n\tat sun.reflect.NativeMethodAccessorImpl.invoke0(Native Method)",
		javaCrashNull + "\n\tat java.base/java.lang.reflect.Method.invoke(Method.java:580)\n\tat sun.reflect.NativeMethodAccessorImpl.invoke0(Native Method)\n\tat com.example.shop.OrderService.validate(OrderService.java:87)",
	}
}

func javaCamelMessageCases() []string {
	return []string{
		"java.lang.NullPointerException: declaredClass is null",
		"java.lang.IllegalStateException: classLoader was not initialised",
		"java.lang.IllegalStateException: a declaredClass is null, classLoader too",
	}
}

func javaBadFollowUpCases() map[string]string {
	return map[string]string{
		"camel call":             "java.lang.NullPointerException: declaredClass.isNull()",
		"camel loader call":      "java.lang.NullPointerException: classLoader.loadClass(\"x\")",
		"camel class call":       "java.lang.NullPointerException: OgnlContext.size()",
		"camel class word":       "java.lang.NullPointerException: OgnlContext is null",
		"camel bean word":        "java.lang.NullPointerException: PropertyUtilsBean missing",
		"camel bracket":          "java.lang.NullPointerException: declaredClass[0]",
		"camel dotted token":     "java.lang.NullPointerException: com.example.declaredClass",
		"camel safe navigation":  "java.lang.NullPointerException: declaredClass?.isNull",
		"camel code beside word": "java.lang.NullPointerException: declaredClass ${7}",
		"camel payload alone":    "declaredClass",
		"camel loader alone":     "classLoader",
		"frame wrong source":     "java.lang.NullPointerException: example failure\n\tat java.base/java.lang.reflect.Method.invoke(Other.java:1)",
		"frame bad location":     "java.lang.NullPointerException: example failure\n\tat java.lang.reflect.Method.invoke(1)",
		"frame package no class": "java.lang.NullPointerException: example failure\n\tat java.lang.reflect.invoke(Method.java:580)",
		"frame class as package": "java.lang.NullPointerException: example failure\n\tat java.lang.String.Helper.run(Helper.java:1)",
	}
}

func TestJavaExceptionReflectionFramesAndCamelWords(t *testing.T) {
	t.Parallel()
	names := bundledJavaClasses(t)
	for _, value := range append(javaReflectionFrameCases(), javaCamelMessageCases()...) {
		if !onlyJavaExceptions(names, []string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	for name, value := range javaBadFollowUpCases() {
		if onlyJavaExceptions(names, []string{value}) {
			t.Errorf("%s: confirmed %q", name, value)
		}
		if onlyJavaExceptions(names, []string{javaCrashNull, value}) || onlyJavaExceptions(names, []string{value, javaCrashNull}) {
			t.Errorf("%s: confirmed beside a crash report", name)
		}
	}
}

func TestJavaExceptionReflectionAndCamelWordsThroughEngine(t *testing.T) {
	t.Parallel()
	a, runtime, options := javaPackRuntime(t, nil)
	offApp, offRuntime, offOptions := javaPackRuntime(t, func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	good := append(javaReflectionFrameCases(), javaCamelMessageCases()...)
	for _, value := range good {
		for surface, request := range javaSurfaces(value) {
			if result, blocked := markupInspect(a, runtime, options, request()); blocked || !slices.Equal(result.ProseWaived, []int{javaClassRule}) || !slices.Contains(result.RuleIDs, javaClassRule) {
				t.Errorf("%q %s: blocked=%v waived=%v ids=%v", value, surface, blocked, result.ProseWaived, result.RuleIDs)
			}
			if result, blocked := markupInspect(offApp, offRuntime, offOptions, request()); !blocked || !slices.Contains(result.RuleIDs, javaClassRule) {
				t.Errorf("%q %s: the default behaviour must refuse it: blocked=%v ids=%v", value, surface, blocked, result.RuleIDs)
			}
		}
	}
	bad := javaBadFollowUpCases()
	for name, value := range bad {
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
	jsonPayload := `{"exception":"` + javaCrashNull + `","payload":"declaredClass"}`
	if result, blocked := markupInspect(a, runtime, options, decodeRequest("POST", "/api/crashes", "application/json", jsonPayload, nil)); !blocked || !slices.Contains(result.RuleIDs, javaClassRule) {
		t.Errorf("json camel payload beside report: blocked=%v ids=%v waived=%v", blocked, result.RuleIDs, result.ProseWaived)
	}
	formPayload := "exception=" + javaCrashNull + "&payload=classLoader"
	if result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/api/crashes", formPayload)); !blocked || !slices.Contains(result.RuleIDs, javaClassRule) {
		t.Errorf("form camel payload beside report: blocked=%v ids=%v waived=%v", blocked, result.RuleIDs, result.ProseWaived)
	}
}
