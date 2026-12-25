package app

import (
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const (
	geometryPolygon = "POLYGON((9.98 53.55, 10.02 53.55, 10.02 53.57, 9.98 53.57, 9.98 53.55))"
	geometryLine    = "LINESTRING(9.98 53.55, 10.02 53.55)"
	geometryArea    = "GEOMETRYCOLLECTION(POINT(4 6), LINESTRING(4 6, 7 10))"
)

// nestedGeometry is one point inside depth geometry collections.
func nestedGeometry(depth int) string {
	return strings.Repeat("GEOMETRYCOLLECTION(", depth) + "POINT(0 0)" + strings.Repeat(")", depth)
}

func TestGeometries(t *testing.T) {
	t.Parallel()
	for _, value := range []string{
		geometryPolygon, geometryLine, geometryArea,
		"MULTIPOINT((9.98 53.55), (10.02 53.55))", "MULTIPOINT(9.98 53.55, 10.02 53.55)",
		"GEOMETRYCOLLECTION(POINT(0 0), POLYGON((0 0, 1 0, 1 1, 0 0)))",
		"GEOMETRYCOLLECTION(POINT EMPTY, LINESTRING(0 0, 1 1))",
		"MULTIPOLYGON(((0 0, 1 0, 1 1, 0 0)), ((2 2, 3 2, 3 3, 2 2)))",
		"MULTIPOLYGON(((0 0, 1 0, 1 1, 0 0)))",
		"MULTILINESTRING((0 0, 1 1), (2 2, 3 3))",
		"polygon((0 0, 4 0, 4 4, 0 0))", "Polygon((0 0, 4 0, 4 4, 0 0))",
		"POLYGON ((0 0, 1 0, 1 1, 0 0))", "  POLYGON ( ( 0 0 , 1 0 , 1 1 , 0 0 ) )  ",
		"POLYGON((0 0,1 0,1 1,0 0))", "POLYGON((-9.98 -53.55, -10.02 -53.55, -10.02 -53.57, -9.98 -53.55))",
		"POLYGON((+9.98 +53.55, +10.02 +53.55, +10.02 +53.57, +9.98 +53.55))",
		"POLYGON Z ((0 0 1, 1 0 1, 1 1 1, 0 0 1))", "POLYGON M ((0 0 1, 1 0 1, 1 1 1, 0 0 1))", "POINT ZM (1 2 3 4)",
		"LINESTRING(0 0,\n 1 1,\n 2 0)", "LINESTRING(0 0,\r\n\t1 1)",
		"POLYGON((0 0, 4 0, 4 4, 0 0), (1 1, 2 1, 2 2, 1 1))",
		"POINT(9.98 53.55)", "POINT(0.5 -0.25)", "POINT EMPTY", "POLYGON EMPTY", "GEOMETRYCOLLECTION EMPTY",
		nestedGeometry(geometryMaxDepth),
	} {
		if !onlyGeometries([]string{value}) {
			t.Errorf("not confirmed: %q", value)
		}
	}
	if !onlyGeometries([]string{geometryPolygon, geometryLine}) || onlyGeometries(nil) {
		t.Error("wrong verdict on several values or on none")
	}
	half := "LINESTRING(" + strings.Repeat("1 1, ", geometryMaxBytes/10) + "1 1)"
	if !onlyGeometries([]string{half}) || onlyGeometries([]string{half, half}) {
		t.Error("the size is not bounded over all values")
	}
}

func TestNoGeometries(t *testing.T) {
	t.Parallel()
	for name, value := range map[string]string{
		"nothing": "", "blank": " \t\r\n", "word": "polygon", "call without arguments": "polygon()", "blank arguments": "polygon( )",
		"call without brackets": "polygon 0 0", "name in front": "x polygon((0 0, 1 1, 0 0))", "number in front": "1 polygon((0 0, 1 1, 0 0))",
		"select in front": "select polygon((0 0))", "operator in front": "1 or polygon((0 0))", "name with a prefix": "x_polygon((0 0))",
		"name with a suffix": "polygons((0 0))", "prefixed name": "ST_Polygon((0 0))", "unknown type": "CIRCLE((0 0), 1)",
		"two geometries": "POLYGON((0 0, 1 1, 0 0)) POINT(0 0)", "two points": "POINT(0 0) POINT(1 1)", "text behind": "POLYGON((0 0, 1 1, 0 0)) extra",
		"one ordinate": "POINT(1)", "five ordinates": "POINT(0 0 0 0 0)", "glued ordinates": "POLYGON((0 0+1, 1 1, 0 0))",
		"glued minus": "POINT(1-2 3)", "two dots": "POINT(1.2.3 4)", "trailing dot": "POINT(1. 2)", "leading dot": "POINT(.5 .5)",
		"exponent": "POINT(1e5 2)", "hexadecimal": "POINT(0x1 2)", "trailing letter": "POINT(1a 2)",
		"double point brackets": "POINT((0 0))", "extra brackets at the end": "POINT(0 0))", "missing brackets": "POINT 0 0",
		"unclosed": "POLYGON((0 0, 1 1, 0 0)", "unclosed point": "POINT(0 0", "empty ring": "POLYGON((0 0, 1 1, 0 0), ())",
		"empty body": "POLYGON(())", "leading comma": "POLYGON(,(0 0))", "trailing comma": "POLYGON((0 0, 1 1, 0 0),)",
		"extra brackets": "POLYGON(((0 0, 1 1, 0 0)))", "point in polygon": "POLYGON((POINT(0 0)))",
		"collection without members": "GEOMETRYCOLLECTION()", "collection with numbers": "GEOMETRYCOLLECTION(0 0)",
		"collection trailing comma": "GEOMETRYCOLLECTION(POINT(0 0),)", "collection unclosed": "GEOMETRYCOLLECTION(POINT(0 0)",
		"word in call": "polygon(name)", "word in coordinates": "POLYGON((0 0, name, 0 0))", "call in coordinates": "POLYGON((sleep(5) 0, 1 1, 0 0))",
		"subquery": "polygon((select 1))", "select in call": "polygon(select 1)", "subquery in coordinates": "POLYGON((0 0, (select 1), 0 0))",
		"union in collection": "GEOMETRYCOLLECTION(POINT(0 0) UNION SELECT 1)", "select in collection": "GEOMETRYCOLLECTION(POINT(0 0), SELECT 1)",
		"quote": "polygon('x')", "quote in coordinates": "POLYGON((0 0, 1 1, 'x'))", "double quote": "POLYGON((0 0, 1 1, \"x\"))",
		"quoted call": "'POLYGON((0 0, 1 1, 0 0))'", "double quoted call": "\"POLYGON((0 0, 1 1, 0 0))\"", "quote beside": "POLYGON((0 0, 1 1, 0 0))' or '1'='1",
		"comment beside": "POLYGON((0 0, 1 1, 0 0)) -- x", "comment in front": "-- POLYGON((0 0))", "block comment beside": "POLYGON((0 0, 1 1, 0 0)) /* x */",
		"block comment inside": "POLYGON((0 0, 1 1 /* x */, 0 0))", "comment in name": "polygon/**/((0 0, 1 1, 0 0))", "hash comment": "POLYGON((0 0, 1 1, 0 0)) # x",
		"escape beside": "POLYGON((0 0, 1 1, 0 0)) %27", "escape inside": "POLYGON((0 0, 1 1 %2c 0 0))", "encoded call": "POLYGON%28%280 0%2c 1 1%29%29",
		"backslash": `POLYGON((0 0, 1 1, 0 0)) \x`, "semicolon beside": "LINESTRING(0 0, 1 1); DROP TABLE t", "semicolon inside": "POLYGON((0 0; 1 1, 0 0))",
		"and beside": "POLYGON((0 0, 1 1, 0 0)) AND 1=1", "or beside": "POLYGON((0 0, 1 1, 0 0)) or 1=1", "comparison beside": "POLYGON((0 0, 1 1, 0 0))=1",
		"ampersand beside": "POLYGON((0 0, 1 1, 0 0)) & 1", "newline with a statement": "POLYGON((0 0, 1 1, 0 0))\nunion select 1",
		"extra dimension": "POLYGON ZZ ((0 0, 1 1, 0 0))", "dimension inside": "POLYGON (Z (0 0))", "dimension without brackets": "POINT Z 0 0",
		"too deep": nestedGeometry(geometryMaxDepth + 1), "nul": "POLYGON((0 0, 1 1, 0 0))\x00", "vertical tab": "\x0bPOLYGON((0 0, 1 1, 0 0))",
		"form feed": "POLYGON((0 0, 1 1, 0 0))\x0c", "delete": "POLYGON((0 0, 1 1, 0 0))\x7f", "invalid UTF-8": geometryPolygon + "\xff",
		"other letters": "POLYGON((０ 0, 1 1, 0 0))", "other name letters": "pоlygon((0 0, 1 1, 0 0))",
		"too long":         "LINESTRING(" + strings.Repeat("1 1, ", geometryMaxBytes/5) + "1 1)",
		"too long padding": geometryPolygon + strings.Repeat(" ", geometryMaxBytes),
	} {
		if onlyGeometries([]string{value}) || onlyGeometries([]string{geometryPolygon, value}) || onlyGeometries([]string{value, geometryPolygon}) {
			t.Errorf("%s: confirmed %q", name, value)
		}
	}
}

func TestGeometryPassWithEvidence(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	field := "wkt=" + url.QueryEscape(geometryPolygon)
	requests := map[string]func() *http.Request{
		"form": func() *http.Request {
			return proseRequest("POST", "/gis/import", "name=Meadow+7&srid=4326&wkt="+url.QueryEscape(geometryPolygon))
		},
		"json": func() *http.Request {
			return decodeRequest("POST", "/api/areas", "application/json", `{"name":"Meadow 7","wkt":"`+geometryPolygon+`"}`, nil)
		},
	}
	for name, request := range requests {
		result, blocked := markupInspect(a, runtime, options, request())
		if blocked || !slices.Equal(result.ProseWaived, []int{sqlFunctionRule}) || !slices.Contains(result.RuleIDs, sqlFunctionRule) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	for name, value := range map[string]string{
		"line": geometryLine, "collection": geometryArea, "multipolygon": "MULTIPOLYGON(((0 0, 1 0, 1 1, 0 0)))",
	} {
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/gis/import", "wkt="+url.QueryEscape(value)))
		if blocked || !slices.Equal(result.ProseWaived, []int{sqlFunctionRule}) {
			t.Errorf("%s: blocked=%v waived=%v ids=%v", name, blocked, result.ProseWaived, result.RuleIDs)
		}
	}
	for attack, more := range map[string]string{
		"second value": "&wkt=" + url.QueryEscape("1 or 1=1"), "other field": "&note=" + url.QueryEscape("1 or 1=1"),
		"same value": url.QueryEscape(" or 1=1"), "union beside": url.QueryEscape(" UNION SELECT password FROM members"),
		"quote beside": url.QueryEscape("' or '1'='1"), "comment beside": url.QueryEscape(" -- note"),
		"escape beside": url.QueryEscape(" %27"), "semicolon beside": url.QueryEscape("; DROP TABLE members"),
		"function call beside": url.QueryEscape(" or sleep(5)"), "name of a field": "&" + url.QueryEscape(geometryPolygon) + "=1",
		"command": url.QueryEscape(";cat /etc/passwd"),
	} {
		result, blocked := markupInspect(a, runtime, options, proseRequest("POST", "/gis/import", field+more))
		if !blocked {
			t.Errorf("%s: passed: ids=%v waived=%v", attack, result.RuleIDs, result.ProseWaived)
		}
	}
	_, off, offOptions := proseRuntime(t, "block", func(o *managedSignatureOptions) { o.ProseConfirmation = "off" })
	if result, blocked := markupInspect(a, off, offOptions, requests["form"]()); !blocked || len(result.ProseWaived) > 0 {
		t.Errorf("off: blocked=%v waived=%v", blocked, result.ProseWaived)
	}
}

// FuzzGeometries: a confirmed value holds only geometry keywords, coordinate
// numbers and punctuation, and nothing beside a geometry is confirmed with it.
func FuzzGeometries(f *testing.F) {
	for _, seed := range []string{
		geometryPolygon, geometryLine, "MULTIPOINT((0 0), (1 1))", geometryArea, "POLYGON EMPTY",
		"POLYGON((0 0,", "(((", "polygon(select 1)", "POLYGON((0 0, 1 1)) -- x", "POLYGON((0 0+1, 1 1))",
	} {
		f.Add(seed)
	}
	words := regexp.MustCompile(`[A-Za-z]+`)
	allowed := map[string]bool{"z": true, "m": true, "zm": true, "empty": true}
	for name := range geometryKinds {
		allowed[name] = true
	}
	foreign := regexp.MustCompile(`[^A-Za-z0-9 \t\r\n+.,()-]`)
	f.Fuzz(func(t *testing.T, value string) {
		if onlyGeometries([]string{value}) {
			if foreign.MatchString(value) || strings.Contains(value, "--") {
				t.Errorf("confirmed %q with a foreign character", value)
			}
			for _, word := range words.FindAllString(value, -1) {
				if !allowed[strings.ToLower(word)] {
					t.Errorf("confirmed %q with the word %q", value, word)
				}
			}
			if strings.Count(value, "(") != strings.Count(value, ")") {
				t.Errorf("confirmed %q with unbalanced brackets", value)
			}
		}
		for _, attack := range []string{
			value + " or 1=1", value + "' or '1'='1", value + " -- x", value + " (select 1)",
			"1 and " + value, value + "; drop table t", value + " UNION SELECT 1",
			"x " + value, "(" + value + ")", value + " extra",
		} {
			if onlyGeometries([]string{attack}) {
				t.Errorf("confirmed %q", attack)
			}
		}
	})
}

func BenchmarkGeometries(b *testing.B) {
	fill := func(part string) string { return strings.Repeat(part, geometryMaxBytes/len(part)) }
	for name, value := range map[string]string{
		"polygon": geometryPolygon, "line": "LINESTRING(" + strings.Repeat("9.98 53.55, ", 600) + "9.98 53.55)",
		"collection": "GEOMETRYCOLLECTION(" + strings.Repeat("POINT(0 0), ", 400) + "POINT(0 0))",
		"spaces":     "POLYGON(" + strings.Repeat(" ", geometryMaxBytes-20) + ")",
		"brackets":   fill("("), "words": fill("polygon "),
		"nested": strings.Repeat("GEOMETRYCOLLECTION(", 40) + "POINT(0 0)" + strings.Repeat(")", 40),
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				onlyGeometries([]string{value})
			}
		})
	}
}
