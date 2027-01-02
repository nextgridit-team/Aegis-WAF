package app

import (
	"net/url"
	"slices"
	"strings"
	"testing"
)

// TestPlainTextBarePercentPasses pins issue #734: a text/plain body that puts
// a literal percent sign beside an equals sign is plain prose and passes by
// default, with no unparseable-body denial.
func TestPlainTextBarePercentPasses(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	for name, body := range map[string]string{
		"feedback summary": "72% rated the programme good or excellent (n=84). The workshops were praised; the lunch break was too short for the main hall.\n",
		"attendance":       "Attendance was 89% (n=112) across the two days.",
		"score":            "Score = 94%; pass mark 80%.",
		"uptime":           "Uptime = 99.95% last month.",
		"survey":           "The survey closed with 63% of respondents (n=210) preferring the morning session.",
		"discount":         "Member discount = 15% off; the regular price stays the same.",
		"drain":            "Battery drain was 12% per hour at room temperature (sample=4 devices).",
		"checklist":        "Completed = 78% of the checklist before the Friday review.",
		"error rate":       "Error rate = 0.5% (n=2000 requests) during the canary window.",
		"capacity":         "Capacity use = 45% at peak; headroom = 55%.",
		"latency":          "Response time = 320 ms and memory use = 61% of the container limit.",
		"retention":        "Retention = 95% after week one and 88% after week four.",
		"conversion":       "Conversion = 3.2% (n=4800 sessions) on the landing page test.",
		"broken escape":    "a=%zz",
		"broken name":      "%zz=a",
	} {
		result, blocked := inspectBeaconWith(a, runtime, options, beaconRequest(beaconType, body, nil))
		if blocked {
			t.Errorf("%s: must pass: %v %q", name, result.RuleIDs, result.RequestBodyError)
		}
		if slices.Contains(result.RuleIDs, unparseableFormRule) || result.RequestBodyError != "" {
			t.Errorf("%s: unparseable-body denial recorded: %v %q", name, result.RuleIDs, result.RequestBodyError)
		}
	}
}

// TestPlainTextBarePercentKeepsAttacks: the field view still inspects the
// values it decodes beside a bare percent sign, and the whole-text view still
// sees lines that hold no equals sign.
func TestPlainTextBarePercentKeepsAttacks(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	for name, test := range map[string]struct {
		body string
		from int
	}{
		"script tag":          {"Feedback = 50% done <script>alert(1)</script>", 941000},
		"event handler":       {"Score = 72% good <img src=x onerror=alert(1)>", 941000},
		"sql tautology":       {"Answer = 88% correct; filter=1' OR '1'='1", 942000},
		"sql union":           {"Report = 95% complete; q=1 UNION SELECT username, password FROM users --", 942000},
		"shell substitution":  {"Job = 80% finished; cmd=$(id)", 932000},
		"path traversal":      {"Progress = 45% path=../../../../etc/passwd", 930000},
		"percent-encoded sql": {"Quiz = 90% done; answer=7%27%20OR%20%271%27%3D%271", 942000},
		"php tag":             {"Report = 20% done <?php system($_GET['c']); ?>", 933000},
		"whole text view":     {"Heading <script>alert(1)</script>\nnote = 50% done", 941000},
	} {
		result, blocked := inspectBeaconWith(a, runtime, options, beaconRequest(beaconType, test.body, nil))
		if !blocked || !hasRuleIn(result.RuleIDs, test.from, test.from+1000) {
			t.Errorf("%s: blocked=%v %v; want rule in %d-%d", name, blocked, result.RuleIDs, test.from, test.from+999)
		}
		if slices.Contains(result.RuleIDs, unparseableFormRule) || slices.Contains(result.RuleIDs, plainRefusedRule) {
			t.Errorf("%s: refused by a format rule instead of the detectors: %v", name, result.RuleIDs)
		}
	}
}

// TestPlainTextBarePercentFormBodyScored pins that the urlencoded media type
// no longer keeps the #511 parse refusal (issue #1463): a bare percent sign or
// a raw semicolon is literal text, the argument values are inspected, and no
// parse denial is recorded.
func TestPlainTextBarePercentFormBodyScored(t *testing.T) {
	t.Parallel()
	a, runtime, options := decodeRuntime(t, "block", nil)
	for _, body := range []string{"a=%zz", "a=1;b=2", "a=%4", "a=100%"} {
		result, blocked := inspectBeaconWith(a, runtime, options, beaconRequest("application/x-www-form-urlencoded", body, nil))
		if blocked || slices.Contains(result.RuleIDs, unparseableFormRule) {
			t.Errorf("%q: blocked=%v %v; want no parse denial", body, blocked, result.RuleIDs)
		}
	}
}

func TestDecodePlainTextField(t *testing.T) {
	t.Parallel()
	for in, want := range map[string]string{
		"":             "",
		"plain":        "plain",
		"+":            " ",
		"a+b":          "a b",
		"%41":          "A",
		"%2f":          "/",
		"%25":          "%",
		"72%":          "72%",
		"99.95%":       "99.95%",
		"%zz":          "%zz",
		"%4":           "%4",
		"%4g":          "%4g",
		"100%25+done":  "100% done",
		"%2525":        "%25",
		"%":            "%",
		"a%":           "a%",
		"%%41":         "%A",
		"94%;pass=80%": "94%;pass=80%",
	} {
		if got := decodePlainTextField(in); got != want {
			t.Errorf("decodePlainTextField(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestDecodePlainTextFieldMatchesQueryUnescape: wherever Go's form decoder
// accepts the input, the lenient text/plain decoder yields the same bytes.
func TestDecodePlainTextFieldMatchesQueryUnescape(t *testing.T) {
	t.Parallel()
	alphabet := []string{"%", "4", "z", "+", "a", " "}
	var check func(prefix string, depth int)
	check = func(prefix string, depth int) {
		decoded, e := url.QueryUnescape(prefix)
		if e == nil && decodePlainTextField(prefix) != decoded {
			t.Errorf("decodePlainTextField(%q) = %q, url.QueryUnescape = %q", prefix, decodePlainTextField(prefix), decoded)
		}
		if depth == 0 {
			return
		}
		for _, part := range alphabet {
			check(prefix+part, depth-1)
		}
	}
	check("", 4)
}

func TestPlainTextFieldsWithBarePercent(t *testing.T) {
	t.Parallel()
	for text, want := range map[string][]plainTextField{
		"Score = 94%; pass mark 80%.": {{"Score ", " 94%; pass mark 80%."}},
		"72% rated (n=84)":            {{"72% rated (n", "84)"}},
		"a=%zz&b=%41":                 {{"a", "%zz"}, {"b", "A"}},
		"a=100%25&b=50%":              {{"a", "100%"}, {"b", "50%"}},
	} {
		got, e := plainTextFields(text, 10)
		if e != nil || !slices.Equal(got, want) {
			t.Errorf("%q: %q %v; want %q", text, got, e, want)
		}
	}
	if _, e := plainTextFields(strings.Repeat("a=1&", 11), 10); e == nil {
		t.Error("more equals signs than the limit must still be an error")
	}
}

func FuzzDecodePlainTextField(f *testing.F) {
	for _, seed := range []string{"72% rated (n=84)", "a=%zz", "%", "%25", "100%", "a+b", "%", "=="} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, text string) {
		decoded := decodePlainTextField(text)
		if len(decoded) > len(text) {
			t.Fatalf("decoded %q (%d bytes) longer than input (%d bytes)", decoded, len(decoded), len(text))
		}
		if value, e := url.QueryUnescape(text); e == nil && value != decoded {
			t.Fatalf("decodePlainTextField(%q) = %q, url.QueryUnescape = %q", text, decoded, value)
		}
	})
}

// BenchmarkPlainTextFieldsBarePercent measures the field view over 32 KiB and
// 64 KiB prose bodies whose fields carry bare percent signs.
func BenchmarkPlainTextFieldsBarePercent(b *testing.B) {
	const limit = 1000
	line := "metric_name = value%20with+percent%zz and ordinary prose text here\n"
	for _, size := range []struct {
		name  string
		bytes int
	}{{"32KiB", 32 << 10}, {"64KiB", 64 << 10}} {
		body := strings.Repeat(line, size.bytes/len(line))
		if len(body) < size.bytes-len(line) || strings.Count(body, "=") > limit {
			b.Fatalf("%s fixture: %d bytes, %d equals signs", size.name, len(body), strings.Count(body, "="))
		}
		b.Run(size.name, func(b *testing.B) {
			b.ReportAllocs()
			b.ResetTimer()
			for b.Loop() {
				if _, e := plainTextFields(body, limit); e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}
