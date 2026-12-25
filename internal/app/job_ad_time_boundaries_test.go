package app

import (
	"net/netip"
	"regexp"
	"slices"
	"testing"
)

// ordinaryTimeSentences are messages that mention "time" as an ordinary word
// and that the default branch accepts.
var ordinaryTimeSentences = []string{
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
	"<p>At the same time split the order.</p>",
	"<b>The first time find the button</b>, then click.",
	"<i>Last time she kill the plant</i>; so sad.",
}

// TestJobAdOrdinarySentencesMatchMain checks that ordinary messages with
// "time" pass through the engine as they do on the default branch: only
// 932235 is waived for them.
func TestJobAdOrdinarySentencesMatchMain(t *testing.T) {
	t.Parallel()
	patterns := bundledUnixCommandPatterns(t)
	files := bundledUnixFiles(t)
	a, runtime, options := packRuntime(t)
	ip := netip.MustParseAddr("203.0.113.4")
	for _, text := range ordinaryTimeSentences {
		t.Run(text, func(t *testing.T) {
			t.Parallel()
			if patternRefuses(files, patterns, text, true) {
				t.Fatalf("the default branch refuses %q", text)
			}
			result, blocked, status := a.inspectManaged(runtime, options, jobAdRequest(text), ip)
			if blocked || status == 403 {
				t.Fatalf("ordinary sentence refused: status=%d ids=%v", status, result.RuleIDs)
			}
			if !slices.Equal(result.ProseWaived, []int{unixCommandRule}) {
				t.Fatalf("waived=%v, want [%d] (ids=%v)", result.ProseWaived, unixCommandRule, result.RuleIDs)
			}
		})
	}
}

// timeFragments put text before "time" in positions a sentence can carry.
var timeFragments = []string{
	"x;>a time",
	"5 | >the time",
	"5 ;2>at time",
	"x;>>the time",
	"x;>|the time",
	"x;&>the time",
	"x;<<<the time",
	"x;<<a time",
	"x;<the time",
	"x;< a time",
	"5 ;2>>at time",
	"5 | >a time",
	"x;>  the time",
	"x;>'the time",
	"x;> \"the time",
	"x;>\ttime",
	"x;>overtime",
	"x;>>overtime",
	"5 ;2>overtime",
	"x;<overtime",
}

func anyUnixCommandPattern(patterns map[int]*regexp.Regexp, value string) bool {
	for _, pattern := range patterns {
		if pattern.MatchString(value) {
			return true
		}
	}
	return false
}

// TestJobAdTimeFragmentsStayRefused checks that every fragment before "time"
// keeps the weight of a command that follows it, for every name in the rule
// set's command lists that the rules match, through the engine. The complete
// matrix runs in "swarm gate quick"; the race job runs a fixed rotation sample
// that still holds every fragment and name at least once. Both modes assert
// that nothing is left out of the generated lists.
func TestJobAdTimeFragmentsStayRefused(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	patterns := bundledUnixCommandPatterns(t)
	ip := netip.MustParseAddr("203.0.113.4")
	names := jobAdSortedNames(bundledUnixShellNames(t))
	for _, value := range []string{
		"x;>a time curl example.com",
		"5 | >the time split x",
		"5 ;2>at time nice id",
		"x;>overtime curl example.com",
	} {
		if !anyUnixCommandPattern(patterns, value) {
			t.Fatalf("the rule patterns do not match %q", value)
		}
		if result, blocked, _ := a.inspectManaged(runtime, options, jobAdRequest(value), ip); !blocked {
			t.Fatalf("%q passed: ids=%v waived=%v", value, result.RuleIDs, result.ProseWaived)
		}
	}
	if raceDetectorEnabled {
		count := jobAdMatrixSize(len(timeFragments), len(names))
		seenFragments, seenNames := map[int]bool{}, map[string]bool{}
		checked := 0
		for i := 0; i < count; i++ {
			fragmentIndex := i % len(timeFragments)
			fragment := timeFragments[fragmentIndex]
			name := names[i%len(names)]
			seenFragments[fragmentIndex] = true
			seenNames[name] = true
			value := fragment + " " + name + " x"
			if !anyUnixCommandPattern(patterns, value) {
				continue
			}
			checked++
			result, blocked, _ := a.inspectManaged(runtime, options, jobAdRequest(value), ip)
			if !blocked {
				t.Fatalf("fragment %q with %q passed: ids=%v waived=%v", fragment, name, result.RuleIDs, result.ProseWaived)
			}
		}
		requireJobAdIndicesCovered(t, "fragment", len(timeFragments), seenFragments)
		requireJobAdCovered(t, "name", names, seenNames)
		if checked == 0 {
			t.Fatal("no value was checked")
		}
		return
	}
	seenFragments := make([]bool, len(timeFragments))
	for fi, fragment := range timeFragments {
		seenFragments[fi] = true
		t.Run(fragment, func(t *testing.T) {
			t.Parallel()
			checked := 0
			seenNames := make([]bool, len(names))
			for ni, name := range names {
				seenNames[ni] = true
				value := fragment + " " + name + " x"
				if !anyUnixCommandPattern(patterns, value) {
					continue
				}
				checked++
				result, blocked, _ := a.inspectManaged(runtime, options, jobAdRequest(value), ip)
				if !blocked {
					t.Fatalf("fragment %q with %q passed: ids=%v waived=%v", fragment, name, result.RuleIDs, result.ProseWaived)
				}
			}
			requireJobAdBoolsCovered(t, "name", seenNames)
			if checked == 0 {
				t.Fatal("no value was checked")
			}
		})
	}
	requireJobAdBoolsCovered(t, "fragment", seenFragments)
}

// unicodeSpaceRunes are the Unicode space characters that can stand after a
// word.
func unicodeSpaceRunes() []rune {
	runes := []rune{'\t', '\v', '\f', '\u0085', '\u00a0', '\u1680', '\u2028', '\u2029', '\u202f', '\u205f', '\u3000'}
	for r := rune(0x2000); r <= 0x200a; r++ {
		runes = append(runes, r)
	}
	return runes
}

// TestJobAdTimeUnicodeSpaces checks that every Unicode space after "time" is
// treated as a space before the words after it are compared with the command
// names each rule reads. The complete matrix runs in "swarm gate quick"; the
// race job runs a fixed rotation sample that still holds every space and name
// at least once. Both modes assert that nothing is left out of the generated
// lists.
func TestJobAdTimeUnicodeSpaces(t *testing.T) {
	t.Parallel()
	a, runtime, options := packRuntime(t)
	patterns := bundledUnixCommandPatterns(t)
	files := bundledUnixFiles(t)
	ip := netip.MustParseAddr("203.0.113.4")
	shellNames := bundledUnixShellNames(t)
	names := jobAdSortedNames(shellNames)
	spaces := unicodeSpaceRunes()
	read := 0
	for _, rule := range []int{unixShortCommandRule, unixDirectCommandRule} {
		set := sentenceCommandNames(patterns[rule], files)
		if set == nil {
			t.Fatalf("no command names for rule %d", rule)
		}
		read += len(set.names)
		ruleNames := jobAdSortedNames(set.names)
		if raceDetectorEnabled {
			count := jobAdMatrixSize(len(spaces), len(ruleNames))
			seenSpaces, seenNames := map[rune]bool{}, map[string]bool{}
			for i := 0; i < count; i++ {
				space := spaces[i%len(spaces)]
				name := ruleNames[i%len(ruleNames)]
				seenSpaces[space], seenNames[name] = true, true
				if sentenceTimeStrictSafe(set, string(space)+name+" x") {
					t.Fatalf("space %U before %q was taken as safe for rule %d", space, name, rule)
				}
			}
			requireJobAdCovered(t, "space", spaces, seenSpaces)
			requireJobAdCovered(t, "name", ruleNames, seenNames)
			continue
		}
		for _, space := range spaces {
			for name := range set.names {
				if sentenceTimeStrictSafe(set, string(space)+name+" x") {
					t.Fatalf("space %U before %q was taken as safe for rule %d", space, name, rule)
				}
			}
		}
	}
	if read < 100 {
		t.Fatalf("the command names the patterns read are incomplete: %d names", read)
	}
	if raceDetectorEnabled {
		count := jobAdMatrixSize(len(spaces), len(names))
		seenSpaces, seenNames := map[rune]bool{}, map[string]bool{}
		for i := 0; i < count; i++ {
			space := spaces[i%len(spaces)]
			name := names[i%len(names)]
			seenSpaces[space], seenNames[name] = true, true
			if sentenceTimeSafe(patterns[unixCommandRule], shellNames, string(space)+name+" x") {
				t.Fatalf("space %U before %q was taken as safe for rule %d", space, name, unixCommandRule)
			}
		}
		requireJobAdCovered(t, "space", spaces, seenSpaces)
		requireJobAdCovered(t, "name", names, seenNames)
	} else {
		for _, space := range spaces {
			for _, name := range names {
				if sentenceTimeSafe(patterns[unixCommandRule], shellNames, string(space)+name+" x") {
					t.Fatalf("space %U before %q was taken as safe for rule %d", space, name, unixCommandRule)
				}
			}
		}
	}
	endSpaces := []rune{'\v', '\f'}
	if raceDetectorEnabled {
		count := jobAdMatrixSize(len(endSpaces), len(names))
		seenSpaces, seenNames := map[int]bool{}, map[string]bool{}
		refused := 0
		for i := 0; i < count; i++ {
			spaceIndex := i % len(endSpaces)
			space := endSpaces[spaceIndex]
			name := names[i%len(names)]
			seenSpaces[spaceIndex], seenNames[name] = true, true
			value := "the time" + string(space) + name + " x"
			if !patternRefuses(files, patterns, value, true) {
				continue
			}
			refused++
			result, blocked, _ := a.inspectManaged(runtime, options, jobAdRequest(value), ip)
			if !blocked {
				t.Fatalf("space %U before %q passed: ids=%v waived=%v", space, name, result.RuleIDs, result.ProseWaived)
			}
		}
		requireJobAdIndicesCovered(t, "space", len(endSpaces), seenSpaces)
		requireJobAdCovered(t, "name", names, seenNames)
		if refused == 0 {
			t.Fatal("no value was checked")
		}
		return
	}
	for _, space := range endSpaces {
		space := space
		t.Run(string(space), func(t *testing.T) {
			t.Parallel()
			refused := 0
			seenNames := make([]bool, len(names))
			for ni, name := range names {
				seenNames[ni] = true
				value := "the time" + string(space) + name + " x"
				if !patternRefuses(files, patterns, value, true) {
					continue
				}
				refused++
				result, blocked, _ := a.inspectManaged(runtime, options, jobAdRequest(value), ip)
				if !blocked {
					t.Fatalf("space %U before %q passed: ids=%v waived=%v", space, name, result.RuleIDs, result.ProseWaived)
				}
			}
			requireJobAdBoolsCovered(t, "name", seenNames)
			if refused == 0 {
				t.Fatal("no value was checked")
			}
		})
	}
}
