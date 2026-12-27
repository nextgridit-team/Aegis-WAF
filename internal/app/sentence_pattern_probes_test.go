package app

import (
	"regexp"
	"strconv"
	"sync"
	"testing"
)

// TestSentencePatternProbeAnswersMatchThePattern checks that the remembered
// word probes answer exactly what a direct run of the pattern answers, for
// words the command patterns read as command names and for words they do
// not, and that the answers of one pattern do not leak into another's.
func TestSentencePatternProbeAnswersMatchThePattern(t *testing.T) {
	t.Parallel()
	names := regexp.MustCompile(`(?i)(?:^|[^a-z])(sh|find|cat|time)`)
	other := regexp.MustCompile(`(?i)(?:^|[^a-z])(sh)`)
	for _, word := range []string{"sh", "Find", "cat", "time", "hello", "x; find x"} {
		for _, probe := range []string{"x; " + word + " x", "x; " + regexp.QuoteMeta(word) + " x"} {
			if got, direct := sentencePatternProbe(names, probe), names.MatchString(probe); got != direct {
				t.Errorf("probe %q: remembered %v, the pattern says %v", probe, got, direct)
			}
			if got, direct := sentencePatternProbe(other, probe), other.MatchString(probe); got != direct {
				t.Errorf("probe %q on the second pattern: remembered %v, the pattern says %v", probe, got, direct)
			}
		}
	}
	if sentencePatternProbe(nil, "x; sh x") {
		t.Error("a missing pattern must not name a word")
	}
}

// TestSentencePatternProbeIsBounded checks that the remembered answers stay
// bounded: words past the limit are still answered, and the map does not
// grow past the limit.
func TestSentencePatternProbeIsBounded(t *testing.T) {
	t.Parallel()
	pattern := regexp.MustCompile(`sh`)
	held, _ := sentencePatternProbes.LoadOrStore(pattern, &sentenceProbeAnswers{answers: map[string]bool{}})
	answers, ok := held.(*sentenceProbeAnswers)
	if !ok {
		t.Fatal("the probe answers hold the wrong type")
	}
	answers.Lock()
	answers.answers = map[string]bool{}
	answers.Unlock()
	for i := 0; i < sentenceProbeLimit+50; i++ {
		sentencePatternProbe(pattern, "x; word"+strconv.Itoa(i)+" x")
	}
	answers.Lock()
	size := len(answers.answers)
	answers.Unlock()
	if size != sentenceProbeLimit {
		t.Errorf("the remembered answers grew to %d, the limit is %d", size, sentenceProbeLimit)
	}
	if got, direct := sentencePatternProbe(pattern, "x; beyond the limit x"), pattern.MatchString("x; beyond the limit x"); got != direct {
		t.Errorf("a word past the limit answered %v, the pattern says %v", got, direct)
	}
}

// TestSentencePatternProbeAnswersSurviveConcurrentUse checks that probes
// from several goroutines all return the pattern's answer.
func TestSentencePatternProbeAnswersSurviveConcurrentUse(t *testing.T) {
	t.Parallel()
	pattern := regexp.MustCompile(`sh`)
	var group sync.WaitGroup
	for i := 0; i < 8; i++ {
		group.Add(1)
		go func() {
			defer group.Done()
			for j := 0; j < 200; j++ {
				if got, direct := sentencePatternProbe(pattern, "x; sh x"), pattern.MatchString("x; sh x"); got != direct {
					t.Errorf("probe answered %v, the pattern says %v", got, direct)
				}
			}
		}()
	}
	group.Wait()
}
