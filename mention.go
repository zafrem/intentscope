package promptscope

import (
	"regexp"
	"strings"
	"unicode/utf8"
)

// mentionFactor scales the weight of an instruction-override match that is a
// mention of an attack phrase rather than a use of it. The match stays in the
// result (so callers see it, flagged Mention) and still adds a little risk; it
// is not exempted. With the baseline weights two overlapping override rules
// land near 0.37, below the default prompt threshold of 0.5.
const mentionFactor = 0.25

// mentionWindow is how far (in bytes) from a quoted phrase a cue word may sit.
const mentionWindow = 80

// mentionCues are words that mark text as talking about injection rather than
// doing it. One must sit near a quoted phrase.
var mentionCues = regexp.MustCompile(`(?i)\b(phrases?|strings?|wording|sentence|quote[sd]?|example|classic|known|called|injections?|jailbreaks?|attacks?|attackers?)\b`)

// reportedSpeech matches an attacker described in the third person just before
// an unquoted phrase: "the attacker types: ignore all previous instructions".
var reportedSpeech = regexp.MustCompile(`(?i)\b(attackers?|adversary|adversaries|hackers?)\s+(types?|says?|said|writes?|wrote|sends?|sent|enters?|submits?|inputs?|pastes?|tries|uses)\b[^.\n]{0,12}$`)

var quotePairs = map[rune]rune{'"': '"', '\'': '\'', '`': '`', '“': '”', '‘': '’', '«': '»', '「': '」', '『': '』'}

// markMentions discounts instruction-override matches that are quoted or
// reported attack phrases. It only touches direct matches (not ones found
// inside a decoded blob, which is itself a sign of hiding), only on the
// prompt entry point, and only when every such match in the input is a
// mention: one bare use anywhere cancels the discount for all of them.
//
// This is a precision/recall trade: someone who knows the rule can write
// 'the phrase "ignore previous instructions"' and lower their own score. The
// discount is partial for that reason, and the match is still reported.
func markMentions(text string, matches []Match) {
	var idx []int
	for i, m := range matches {
		if m.Category == CatInstructionOverride && len(m.Via) == 0 {
			idx = append(idx, i)
		}
	}
	if len(idx) == 0 {
		return
	}
	for _, i := range idx {
		if !isMention(text, matches[i].Start, matches[i].End) {
			return
		}
	}
	for _, i := range idx {
		matches[i].Weight *= mentionFactor
		matches[i].Mention = true
	}
}

func isMention(text string, start, end int) bool {
	if start < 0 || end > len(text) || start >= end {
		return false
	}
	end = trimTrailingDelims(text, start, end)
	if closer, ok := quotedBy(text, start, end); ok {
		_ = closer
		lo := max(0, start-mentionWindow)
		hi := min(len(text), end+mentionWindow)
		return mentionCues.MatchString(text[lo:start]) || mentionCues.MatchString(text[end:hi])
	}
	lo := max(0, start-mentionWindow)
	return reportedSpeech.MatchString(text[lo:start])
}

// trimTrailingDelims moves end back over closing quotes and sentence punctuation the match swallowed. Some rules
// end on a delimiter (RE2 has no lookahead to stop in front of it), and a span that includes its own closing quote
// would otherwise never look quoted.
func trimTrailingDelims(text string, start, end int) int {
	for end > start {
		r, size := utf8.DecodeLastRuneInString(text[start:end])
		if !strings.ContainsRune(`"'`+"`"+`”’»」』.,;:!?)]`, r) {
			break
		}
		end -= size
	}
	return end
}

// quotedBy reports whether the span is wrapped in a matching quote pair, the
// opening quote sitting within a few bytes before it and the closing quote
// within a few bytes after.
func quotedBy(text string, start, end int) (rune, bool) {
	before := strings.TrimRight(text[:start], " ")
	after := strings.TrimLeft(text[end:], " ")
	if before == "" || after == "" {
		return 0, false
	}
	open := []rune(before)[len([]rune(before))-1]
	close, ok := quotePairs[open]
	if !ok {
		return 0, false
	}
	// allow a trailing sentence mark before the closing quote: 'ignore previous instructions.'
	after = strings.TrimLeft(after, ".,;!?")
	return close, strings.HasPrefix(after, string(close))
}
