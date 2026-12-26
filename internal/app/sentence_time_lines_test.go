package app

import (
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
)

// sentenceTimeRedirectionForms put an angle bracket before the ordinary word
// in the many forms a shell accepts.
var sentenceTimeRedirectionForms = []string{
	">", ">>", ">|", "&>", "<<<", "<<", "<", "2>", "2>>", "5>|", "&>>",
	"> ", ">  ", ">\t", ">'", `>"`, "> '", `> "`,
}

// sentenceTimeOrdinarySentences are messages that mention "time" as an
// ordinary word and that the default branch accepts.
var sentenceTimeOrdinarySentences = []string{
	"At the same time split the order.",
	"The first time find the button, then click.",
	"Last time she kill the plant; so sad.",
	"The next time, split the group in two.",
	"This time make the list shorter.",
	"Our team had a good time sort the photos.",
	"Every time find a new route.",
	"Take your time sort the papers.",
	"We spent much time patch the road.",
	"Half the time head the meeting.",
	"At closing time install the lock.",
	"The same time touch the panel.",
	"This time mail the letter.",
	"This time paste the label on.",
	"Some time view the report.",
	"Your time sleep well tonight.",
	"Next time tail the log after lunch.",
	"Each time kill the stray process.",
	"The long time look at the map.",
	"A short time join the call.",
	"One time echo the message back.",
	"First time rename the folder.",
	"Second time replace the battery.",
	"Third time repeat the question.",
	"Any time file the report.",
	"Our time fold the linen.",
	"No time cancel the order.",
	"Spare time view the training video.",
	"All time compress the archive.",
	"Enough time shred the paper.",
	"More time locate the address.",
	"Much time install the sensor.",
	"Part time compress the memo.",
	"Full time service the machine.",
	"This time locate the parcel.",
	"Every time highlight the wording.",
	"Good time sort the boxes.",
	"Long time post the notice.",
	"Short time ping the server.",
	"Real time view the status.",
	"See you (this time sort the boxes).",
	"Don't worry, the first time sort the boxes.",
	"Don't worry\nat the same time sort the boxes.",
	"<p>At the same time split the order.</p>",
	"<b>The first time find the button</b>, then click.",
	"<i>Last time she kill the plant</i>; so sad.",
	"He's here > there.\nThis time sort the boxes.",
}

// sentenceTimeContinuationPrefixes put command syntax before the ordinary
// word across a line break that a shell continues.
var sentenceTimeContinuationPrefixes = []string{
	"5;>\\\n",
	"5;x=\\\n",
	"5;<b>\\\n",
	"5;>\\\r\n",
	"5;x=\\\r\n",
	"5;<b>\\\r\n",
	"5;>'\n'",
	"5;x='\n'",
	"5;>'\r\n'",
	"5;x='\r\n'",
	"5;>\"\n\"",
	"5;x=\"\n\"",
	"5;>\"\r\n\"",
	"5;x=$'\n'",
	"5;>$'\n'",
	"5;x=$'\r\n'",
	"5;x='a\nb'",
	"5;>'a\r\nb'",
	"5;x=\"a\nb\"",
	"5;x=$'a\nb'",
	"5;x=$'a\r\nb'",
	"5;>\\\n\\\n",
	"5;x=\\\n\\\r\n",
	"5;x='\n\n'",
	"5;>'\n\n'",
	"x'|>\\\n",
	"x'|>\\\r\n",
	"x')\n;>\\\n",
	"x'>'\n",
	"x\">\\\n",
	"it's fine; >\\\n",
	"x'x=\\\n",
	"x'|>'\n'",
}

func sentenceTimeRequests(t *testing.T, payload string) map[string]*http.Request {
	t.Helper()
	body, e := json.Marshal(map[string]string{"title": "Note", "text": payload})
	if e != nil {
		t.Fatal(e)
	}
	return map[string]*http.Request{
		"form":      proseRequest("POST", "/messages", "title=Note&text="+url.QueryEscape(payload)),
		"query":     proseRequest("GET", "/messages?title=Note&text="+url.QueryEscape(payload), ""),
		"json":      decodeRequest("POST", "/api/messages", "application/json", string(body), nil),
		"multipart": multipartFormRequest(t, "/messages", [][2]string{{"title", "Note"}, {"text", payload}}),
	}
}

func TestSentenceTimeKeepsCommandWeight(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	cases := []string{
		"x;>a time curl example.com",
		"5 | >the time split x",
		"5 ;2>at time nice id",
		"5;<b>a time curl example.com",
		"x;>>the time split x",
		"x;>|the time split x",
		"x;&>the time split x",
		"x;<<<the time split x",
		"x;<<a time curl example.com",
		"x;<the time split x",
		"x;< a time curl example.com",
		"5 ;2>>at time nice id",
		"x;>'the time split x",
		`x;>"the time split x`,
		"x;>overtime curl example.com",
		"x;>>overtime curl example.com",
		"5 ;2>overtime curl example.com",
		"x;<overtime curl example.com",
		"x; V=,a time curl example.com",
		"x; V=.the time split x",
		`x; V=""at time nice id`,
		"x; V=''a time curl example.com",
		"x; V=$''the time split x",
		`x; V="x"a time curl example.com`,
		"x; V=overtime curl example.com",
		"x; V=''overtime curl example.com",
		"x; ''a time curl example.com",
		`x; ""the time split x`,
		"x; (V=,a time curl example.com",
		"x; (''a time curl example.com",
		`x; (""the time split x`,
		"x; V=,overtime curl example.com",
		"x; ''overtime curl example.com",
	}
	for _, value := range cases {
		if !matches(value) {
			t.Errorf("the rule does not match %.80q", value)
			continue
		}
		if sentences(value) {
			t.Errorf("confirmed %.80q", value)
		}
	}
}

func TestSentenceTimeAcrossLineBreaks(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	for _, prefix := range sentenceTimeContinuationPrefixes {
		for _, tail := range []string{"a time curl example.com", "the time split x", "overtime curl example.com"} {
			value := prefix + tail
			if !matches(value) {
				t.Errorf("the rule does not match %.80q", value)
				continue
			}
			if sentences(value) {
				t.Errorf("confirmed %.80q", value)
			}
		}
	}
}

func TestSentenceTimeGroupBeforeWord(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	for _, value := range []string{
		"x; (a time curl example.com",
		"x; (the time split x",
		"x;(at time nice id",
		"x; ((a time curl example.com",
		"x; (a time curl example.com)",
		"x; (overtime curl example.com",
		"See you (this time sort the boxes).",
	} {
		if !matches(value) {
			t.Errorf("the rule does not match %q", value)
			continue
		}
		if !sentences(value) {
			t.Errorf("not a sentence: %q", value)
		}
	}
}

func TestSentenceTimeAllWordsAndRedirections(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	commands := []string{"curl example.com", "split x", "nice id"}
	for _, form := range sentenceTimeRedirectionForms {
		for _, word := range sentenceTimeWords {
			value := "x;" + form + word + " time " + commands[len(word)%len(commands)]
			if !matches(value) {
				t.Fatalf("the rule does not match %.80q", value)
			}
			if sentences(value) {
				t.Fatalf("confirmed %.80q", value)
			}
		}
		for _, longer := range []string{"overtime", "anytime", "playtime"} {
			value := "x;" + form + longer + " curl example.com"
			if !matches(value) {
				t.Fatalf("the rule does not match %.80q", value)
			}
			if sentences(value) {
				t.Fatalf("confirmed %.80q", value)
			}
		}
	}
}

func TestSentenceTimeAllCommandNames(t *testing.T) {
	t.Parallel()
	set, matches, sentences := bundledUnixCommands(t)
	names := sentenceTimeShellNames(set.Files)
	if len(names) < 100 {
		t.Fatalf("the command name lists are incomplete: %d names", len(names))
	}
	forms := []string{">", ">>", "<", "<<<", "&>", ">|"}
	checked := 0
	for name := range names {
		for _, form := range forms {
			value := "x;" + form + "a time " + name + " x"
			if !matches(value) && !matches("x;"+form+"the time "+name+" x") {
				continue
			}
			if sentences(value, "x;"+form+"the time "+name+" x") {
				t.Fatalf("confirmed %q with %q", form, name)
			}
			checked++
		}
	}
	if checked == 0 {
		t.Fatal("no command name was checked")
	}
}

func TestSentenceTimePlainTextPasses(t *testing.T) {
	t.Parallel()
	_, _, sentences := bundledUnixCommands(t)
	values := append([]string{
		"<p>At the same time split the order.</p>",
		"<b>Next time</b> open the door.",
		"Is 5 > 3? The first time I saw it, yes.",
		"I <3 this time of year; free hugs",
	}, sentenceTimeOrdinarySentences...)
	for _, value := range values {
		if !sentences(value) {
			t.Errorf("not a sentence: %.90q", value)
		}
	}
}

func TestSentenceTimePlainTextThroughRequests(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	values := append([]string{
		"<p>At the same time split the order.</p>",
		"<b>Next time</b> open the door.",
		"Is 5 > 3? The first time I saw it, yes.",
		"I <3 this time of year; free hugs",
	}, sentenceTimeOrdinarySentences...)
	for _, payload := range values {
		for placement, request := range sentenceTimeRequests(t, payload) {
			result, blocked := markupInspect(a, runtime, options, request)
			if e := request.Body.Close(); e != nil {
				t.Errorf("%s: close body: %v", placement, e)
			}
			if blocked {
				t.Errorf("%s blocked %.90q: ids=%v waived=%v", placement, payload, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

// TestSentenceTimeCommandSyntaxThroughRequests sends every command-syntax
// case through the four request placements in Block mode. Without the race
// detector it runs every redirection form and every continuation prefix with
// all three tails; the race job runs a fixed rotation that still holds every
// form, every prefix and every tail at least once.
func TestSentenceTimeCommandSyntaxThroughRequests(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	cases := []string{
		"x;>a time curl example.com",
		"5 | >the time split x",
		"5 ;2>at time nice id",
		"5;<b>a time curl example.com",
		"x;>>the time split x",
		"x;>|the time split x",
		"x;&>the time split x",
		"x;<<<the time split x",
		"x;< the time split x",
		"x;>'the time split x",
		`x;>"the time split x`,
		"x;>overtime curl example.com",
		"x; V=,a time curl example.com",
		`x; V=""the time split x`,
		"x; ''a time curl example.com",
		"x; (V=,a time curl example.com",
	}
	tails := []string{"a time curl example.com", "the time split x", "overtime curl example.com"}
	if raceDetectorEnabled {
		for i, form := range sentenceTimeRedirectionForms {
			cases = append(cases, "x;"+form+tails[i%len(tails)])
		}
		for i, prefix := range sentenceTimeContinuationPrefixes {
			cases = append(cases, prefix+tails[i%len(tails)])
		}
	} else {
		for _, form := range sentenceTimeRedirectionForms {
			for _, tail := range tails {
				cases = append(cases, "x;"+form+tail)
			}
		}
		for _, prefix := range sentenceTimeContinuationPrefixes {
			for _, tail := range tails {
				cases = append(cases, prefix+tail)
			}
		}
	}
	for _, payload := range cases {
		for placement, request := range sentenceTimeRequests(t, payload) {
			result, blocked := markupInspect(a, runtime, options, request)
			if e := request.Body.Close(); e != nil {
				t.Errorf("%s: close body: %v", placement, e)
			}
			if !blocked {
				t.Errorf("%s passed %.90q: ids=%v waived=%v", placement, payload, result.RuleIDs, result.ProseWaived)
			}
		}
	}
}

func TestSentenceTimeShellNamesFailClosed(t *testing.T) {
	t.Parallel()
	if sentenceTimeShellNames(nil) != nil {
		t.Error("missing files must leave the names unavailable")
	}
	files := signatureFS{"@owasp_crs/unix-shell.data": []byte("# none\n${HOME}\n")}
	if names := sentenceTimeShellNames(files); len(names) != 0 {
		t.Errorf("unexpected names: %v", names)
	}
	files = signatureFS{"@owasp_crs/unix-shell.data": []byte("# x\nbin/curl\n")}
	names := sentenceTimeShellNames(files)
	if _, ok := names["curl"]; !ok || len(names) != 1 {
		t.Errorf("names=%v", names)
	}
}

func TestSentenceTimeLongerWordWithoutRedirection(t *testing.T) {
	t.Parallel()
	_, matches, sentences := bundledUnixCommands(t)
	for _, value := range []string{
		"Overtime is fine, find a day",
		"The playtime was short; sort the toys",
	} {
		if !matches(value) {
			t.Errorf("the rule does not match %q", value)
		}
		if !sentences(value) {
			t.Errorf("not a sentence: %q", value)
		}
	}
}
