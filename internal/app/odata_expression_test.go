package app

import (
	"slices"
	"strings"
	"testing"
)

func TestODataOptionsAccepted(t *testing.T) {
	t.Parallel()
	for _, option := range []string{
		"$top=0", "$skip=100", "$count=false", "$levels=max", "$levels=3", "$select=*", "$select=Id, Address/City",
		"$orderby=Name", "$orderby=Name asc,Address/City desc", "$orderby=length(Name) desc",
		"$filter=IsActive", "$filter=not IsActive", "$filter=not (A eq 1 or B ne null)", "$filter=not(A eq 1)", "$filter=not contains(A,'b')",
		"$filter=(A gt 5 and A lt 10) or B eq true", "$filter=( A le -1.5 )", "$filter=A mul 2 add 1 ge B div 3",
		"$filter=A eq 2026-01-31", "$filter=A lt 2026-01-31T10:00:00.123+01:00", "$filter=A eq 10:15:00", "$filter=A eq 12.5M",
		"$filter=A eq 7a1b2c3d-1234-4abc-9def-001122334455", "$filter=A eq guid'7a1b2c3d-1234-4abc-9def-001122334455'",
		"$filter=A ge datetime'2026-01-31T00:00:00'", "$filter=A eq Shop.Color'Red'", "$filter=A has Shop.Color'Red'",
		"$filter=A in (1, 2,3)", "$filter=A/any()", "$filter=A/any(x:x/B eq 'c' and x/D gt 1)", "$filter=A/all(x: x ne 0)", "$filter=A/$count gt 2",
		"$filter=$it/A eq 1", "$filter=concat(concat(A,', '),B) eq 'c, d'", "$filter=now() gt A", "$filter=Größe eq 1", `$filter=A eq 'DOMAIN\user'`,
		"$expand=A,B/C", "$expand=A($select=B;$expand=C($top=1))", "$expand=A($filter=B eq 'x;y)')", "$expand=*($levels=2)", "$filter=", "$top=",
	} {
		name, value, _ := strings.Cut(option, "=")
		if _, valid := parseODataOption(name, value); !valid {
			t.Errorf("%s was refused", option)
		}
	}
}

func TestODataOptionsRefused(t *testing.T) {
	t.Parallel()
	deep := strings.Repeat("(", odataMaxDepth+1)
	for _, option := range []string{
		"$where=1", "$ne=", "$search=a", "top=1", "$top=-1", "$top=1 or 1", "$top=12345678901", "$count=1", "$levels=min",
		"$filter=A = 1", "$filter=A eq 1--", "$filter=A eq 1 --", "$filter=A eq 1;B", "$filter=A eq 1 /**/", "$filter=A eq 1#", "$filter=1=1",
		"$filter=A eq", "$filter=A eq 1 or", "$filter=A eq 1 B eq 2", "$filter=A eq 1or B", "$filter=(A eq 1", "$filter=A eq 1)", "$filter=eq eq 1",
		"$filter=sleep(5) eq 0", "$filter=pg_sleep(5)", "$filter=A/sleep(5)", "$filter=A/sleep(x:x eq 1)", "$filter=contains (A,'b')", "$filter=contains(A,'b'", "$filter=A/all()",
		"$filter=1 in (1)", "$filter='a' in ('a')", "$filter=A in (B)", "$filter=A in (select B from C)", "$filter=A in ()", "$filter=A union select B from C",
		"$filter=A eq 'b", "$filter=A eq 'b' 'c'", "$filter=A eq 'b'c", `$filter=A eq 'b\' and C eq ' or 1=1'`, `$filter=A eq 'b\'''`,
		"$filter=A eq 'b%27'", "$filter=A eq 'b\n'", "$filter=A eq 'b\xff'", "$filter=A eq x'0;'", "$filter=A eq \"b\"", "$filter=A eq `b`", "$filter=@p eq 1",
		"$filter=.A eq 1", "$filter=A..B eq 1", "$filter=9A eq 1", "$filter=" + deep + "A" + strings.Repeat(")", odataMaxDepth+1),
		"$filter=A eq '" + strings.Repeat("b", odataMaxBytes) + "'", "$filter=A in (" + strings.Repeat("'b',", odataLiterals) + "'b')",
		"$orderby=A down", "$orderby=A,", "$select=A;B", "$expand=A($where=1)", "$expand=A($top=1", "$expand=A($top=1;)", "$expand=A()", "$expand=A($filter=B = 1)",
	} {
		name, value, _ := strings.Cut(option, "=")
		if _, valid := parseODataOption(name, value); valid {
			t.Errorf("%.80q was accepted", option)
		}
	}
}

func TestODataLiterals(t *testing.T) {
	t.Parallel()
	literals, valid := parseODataOption("$filter", "A eq 'it''s' or B in ('','c') and D/any(x:x eq 'e') and F eq guid'01'")
	if want := []string{"it's", "", "c", "e"}; !valid || !slices.Equal(literals, want) {
		t.Errorf("literals = %q, %v; want %q", literals, valid, want)
	}
	literals, valid = parseODataURL("/a/b?$top=1&$expand=A($filter=B%20eq%20'c%26d')")
	if !valid || !slices.Equal(literals, []string{"c&d"}) {
		t.Errorf("URL literals = %q, %v", literals, valid)
	}
	for _, refused := range []string{"/a", "/a?", "/a?$top=1&", "/a?$top=1&b=2", "/a'?$top=1", "/a?$filter=A%20eq%20%2", "https://example.com/a?$top=1"} {
		if _, valid := parseODataURL(refused); valid {
			t.Errorf("URL %q was accepted", refused)
		}
	}
}

// FuzzODataOption: outside its literals, an accepted value holds none of the
// characters that a SQL comment, a statement end or a comparison needs.
func FuzzODataOption(f *testing.F) {
	for _, seed := range []string{"A eq 'b''c'", "A/any(x:x eq 1)", "contains(A,'b') and not (C in (1,2))", "A eq guid'01'", "-1 eq 2 or 'a' eq 'b'"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, value string) {
		literals, valid := parseODataOption("$filter", value)
		if !valid {
			return
		}
		rest := value
		for _, literal := range literals {
			quoted := "'" + strings.ReplaceAll(literal, "'", "''") + "'"
			before, after, found := strings.Cut(rest, quoted)
			if !found {
				t.Fatalf("literal %q is not in %q", literal, value)
			}
			rest = before + "0" + after
		}
		if strings.ContainsAny(rest, "=<>;#\"`|&*\\@{}[]%!") || strings.Contains(rest, "--") {
			t.Fatalf("%q accepted, remainder %q", value, rest)
		}
	})
}

func BenchmarkODataOption(b *testing.B) {
	for name, value := range map[string]string{
		"filter": "Status eq 'open' and Total gt 100",
		"long":   "A eq 1" + strings.Repeat(" or A eq 1", (odataMaxBytes-6)/10),
		"nested": strings.Repeat("(", odataMaxDepth-1) + "A eq 1" + strings.Repeat(")", odataMaxDepth-1),
	} {
		b.Run(name, func(b *testing.B) {
			for range b.N {
				if _, valid := parseODataOption("$filter", value); !valid {
					b.Fatal("refused")
				}
			}
		})
	}
}
