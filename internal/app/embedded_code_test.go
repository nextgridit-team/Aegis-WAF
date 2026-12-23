package app

import (
	"math/rand"
	"testing"
)

const gifStart = "GIF89a\x01\x00\x01\x00\x80\x00\x00"

// TestHoldsCodeFindsCode: each value runs in at least one PHP version and
// setting, as JSP, or as markup.
func TestHoldsCodeFindsCode(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"tag":                             "<?php f();",
		"upper case":                      "<?PHP\nf();",
		"echo":                            "<?=`x`?>",
		"echo behind an invalid <?php":    "<?php)?><?=1?>",
		"short tag":                       "<?f();",
		"tag without a space":             "<?phpf();",
		"end of file":                     "x<?php",
		"ASP tag":                         "<% f() %>",
		"ASP comment":                     "<% Execute(x) ' it is (",
		"Ruby template":                   "<%= system(x) # ' %>",
		"JSP comment":                     "<%-- ( --%><% f(); %>",
		"broken short tag first":          "<?)?><?php f();",
		"broken ASP tag first":            "<%)%><?php f();",
		"broken PHP first, then JSP":      "<?=)?><% f(); %>",
		"XML first":                       `<?xml version="1.0"?><?php f();`,
		"script tag of PHP 5":             `<script language="php">f();</script>`,
		"PHP 5 ends at script":            "<?php f();</script>)",
		"brackets in a string":            `<?php f(")", '(', "\")");`,
		"brackets in comments":            "<?php /* ( */ // (\n # (\r f();",
		"comment ends with the tag":       "<?php f(); // ( ?>\n)",
		"comment to the end":              "<?php f(); /* (",
		"line comment to the end":         "<?php f(); // (",
		"binary comment":                  "<?php /*\x00\xff(*/ f();",
		"bytes that PHP 5 skips":          "<?php \x01\x02 f();",
		"block across tags":               "<?php if (1) { ?>)<?php } ?>",
		"expression in a string":          `<?php $a = "{$b["("]}("; f();`,
		"expression in a string, nested":  `<?php $a = "{$b["x{$c[")"]}"]}'"; f();`,
		"old style expression":            `<?php $a = "${b}("; f();`,
		"expression in a command":         "<?php $a = `{$b['`']}(`;",
		"string with its own end":         "<?php $a = <<<X\n(\nX;\nf();",
		"attribute of PHP 8":              "<?php #[A(\n1)]\nfunction f() {}",
		"data behind the end of the code": "<?php f(); __HALT_compiler();)))",
		"script":                          "<ScRipt>f()</script>",
		"SVG":                             "<svg onload=f()>",
		"event handler":                   "<img src=x onerror=f()>",
		"frame":                           "<iframe src=//example.org>",
		"page":                            "<!DOCTYPE html>",
		"page without a type":             "<html><body onload=f()>",
	} {
		if !holdsCode([]byte(gifStart + content)) {
			t.Errorf("%s: no code found in %q", name, content)
		}
	}
}

// TestHoldsCodeAllowsData: content that no interpreter compiles.
func TestHoldsCodeAllowsData(t *testing.T) {
	t.Parallel()
	for name, content := range map[string]string{
		"no tag":              "plain data < 3 and 5 > 2",
		"photo metadata":      `<?xpacket begin="" id="W5M0"?><x:xmpmeta xmlns:x="adobe:ns:meta/"/><?xpacket end="w"?>`,
		"XML declaration":     `<?xml version="1.0"?><rdf/>`,
		"closing bracket":     "<?\x91\x02)\xfe",
		"wrong bracket":       "<?\x91(\x02]\xfe",
		"open bracket":        "<?\x91(\x02\xfe",
		"open string":         "<?\x91'\x02\xfe",
		"wrong inside string": "<?\"{$a)}\"",
		"ASP tag":             "<%\x91)\x02",
	} {
		if holdsCode([]byte(gifStart + content)) {
			t.Errorf("%s: %q taken as code", name, content)
		}
	}
}

// TestHoldsCodeAllowsCompressedData: compressed images look random, and a
// chance tag in them must not refuse them. The seed is fixed.
func TestHoldsCodeAllowsCompressedData(t *testing.T) {
	t.Parallel()
	random := rand.New(rand.NewSource(1)) //nolint:gosec // reproducible test data, not a secret
	content, tagged, flagged := make([]byte, 100<<10), 0, 0
	const images = 300
	for range images {
		_, _ = random.Read(content)
		if tags, _ := findCodeTags(content); len(tags) > 0 {
			tagged++
		}
		if holdsCode(content) {
			flagged++
		}
	}
	if tagged < images/2 || flagged > images/50 {
		t.Errorf("%d of %d contain a tag, %d were taken as code", tagged, images, flagged)
	}
}

func FuzzHoldsCode(f *testing.F) {
	for _, seed := range []string{`<?php $a = "{$b["("]}("; f();`, "<?=`{$x}`?><% %>", "<?xml version=?><?'\\", "<?php #[<<<_"} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		// Code that is certain to run must be found whatever stands in front
		// of it outside a tag.
		if tags, _ := findCodeTags(content); len(tags) == 0 && !holdsCode(append(content, " <?php f();"...)) {
			t.Fatalf("code behind %q was not found", content)
		}
		holdsCode(content)
	})
}

func BenchmarkHoldsCode(b *testing.B) {
	random := rand.New(rand.NewSource(1)) //nolint:gosec // reproducible benchmark data, not a secret
	content := make([]byte, 700<<10)
	_, _ = random.Read(content)
	worst := []byte{}
	for len(worst) < len(content) {
		worst = append(worst, "<?php (1);?><%f%>"...)
	}
	for name, data := range map[string][]byte{"image": content, "tags": worst} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			for range b.N {
				holdsCode(data)
			}
		})
	}
}
