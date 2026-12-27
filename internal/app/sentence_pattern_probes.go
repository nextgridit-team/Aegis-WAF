package app

import (
	"regexp"
	"sync"
)

// Word probes of the command patterns, part of sentence confirmation
// (sentence_confirmation.go). The sentence checks ask a rule's compiled
// command pattern whether it reads one word as a command name on its own;
// the answer decides whether an ordinary sentence keeps the rule's weight.
// Each answer costs a full run of the pattern, and the words of ordinary
// text repeat across values and requests, so the answers are remembered
// per pattern. A pattern rebuilt from another rule set gets fresh answers;
// sentence_confirmation.go drops the old pattern's answers with it.

const (
	// sentenceProbeLimit bounds the answers kept for one pattern: the
	// words come from request values, so the map could otherwise grow
	// without end. A full map only stops saving work; every answer is
	// still computed.
	sentenceProbeLimit = 4096
	// sentenceProbeMaxBytes bounds one remembered probe: a value can hold
	// one long word, and a long key would be kept whole.
	sentenceProbeMaxBytes = 256
)

// sentencePatternProbes keeps, per compiled command pattern, the answers of
// the word probes run against it.
var sentencePatternProbes sync.Map // *regexp.Regexp -> *sentenceProbeAnswers

// sentenceProbeAnswers holds the probe answers of one pattern.
type sentenceProbeAnswers struct {
	sync.Mutex
	answers map[string]bool
}

// sentencePatternProbe reports whether pattern matches probe, remembering
// the answer for the next time the same probe runs against the same
// pattern. A probe that is not remembered is answered directly.
func sentencePatternProbe(pattern *regexp.Regexp, probe string) bool {
	if pattern == nil {
		return false
	}
	held, ok := sentencePatternProbes.Load(pattern)
	if !ok {
		held, _ = sentencePatternProbes.LoadOrStore(pattern, &sentenceProbeAnswers{answers: map[string]bool{}})
	}
	answers, ok := held.(*sentenceProbeAnswers)
	if !ok {
		return pattern.MatchString(probe)
	}
	answers.Lock()
	answer, known := answers.answers[probe]
	answers.Unlock()
	if known {
		return answer
	}
	answer = pattern.MatchString(probe)
	if len(probe) <= sentenceProbeMaxBytes {
		answers.Lock()
		if len(answers.answers) < sentenceProbeLimit {
			answers.answers[probe] = answer
		}
		answers.Unlock()
	}
	return answer
}
