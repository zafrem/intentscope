package intentscope

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"unicode"
)

// Engine is safe for concurrent use.
type Engine interface {
	Preprocess(text string) (PreprocessResult, error)
	ScanPrompt(prompt string) (ScanResult, error)
	SanitizeContext(chunk string) (SanitizeResult, error)
	ScanOutput(response string) (OutputResult, error)

	// RegisterPrompt precomputes the n-gram fingerprint of a system prompt (FR-3.1).
	RegisterPrompt(id, systemPrompt string) error
	// RegisterCanary adds an exact-match decoy token (FR-3.2).
	RegisterCanary(id, token string) error

	// Reload atomically swaps the rule set. In-flight scans finish on the old set.
	Reload(rules *RuleSet) error
	RulesVersion() string
}

const fingerprintN = 3 // word n-gram size

type engine struct {
	cfg   Config
	rules atomic.Pointer[RuleSet]

	mu       sync.RWMutex
	prompts  map[string]map[string]struct{} // id -> set of n-grams
	canaries map[string]string              // id -> token
}

// New builds an Engine. rules must be non-nil; use BaselineRules for the
// embedded public pack.
func New(cfg Config, rules *RuleSet) (Engine, error) {
	if rules == nil {
		return nil, ErrNoRules
	}
	e := &engine{
		cfg:      cfg.withDefaults(),
		prompts:  map[string]map[string]struct{}{},
		canaries: map[string]string{},
	}
	e.rules.Store(rules)
	return e, nil
}

func (e *engine) Reload(rules *RuleSet) error {
	if rules == nil || rules.Len() == 0 {
		return ErrInvalidRules
	}
	e.rules.Store(rules)
	return nil
}

func (e *engine) RulesVersion() string { return e.rules.Load().Version() }

// precheck enforces input size and rule availability.
func (e *engine) precheck(n int) error {
	if n > e.cfg.Limits.MaxInputBytes {
		return ErrInputTooLarge
	}
	if rs := e.rules.Load(); rs == nil || rs.Len() == 0 {
		return ErrNoRules
	}
	return nil
}

// limitRuleID is reported (as an obfuscation match) when an encoded blob is
// left undecoded because a decoding limit was reached.
const limitRuleID = "SYS-001"

// ruleSelector chooses which rules a pass runs.
type ruleSelector uint8

const (
	selInvisible  ruleSelector = iota // invisible_char rules only; they must see the raw text
	selPreFold                        // homoglyph rules only; they must see look-alikes before folding
	selNormalized                     // every other rule
	selAll
)

func (s ruleSelector) allows(c Category) bool {
	switch s {
	case selInvisible:
		return c == CatInvisibleChar
	case selPreFold:
		return c == CatHomoglyph
	case selNormalized:
		return c != CatInvisibleChar && c != CatHomoglyph
	}
	return true
}

// scanner runs one inspection over a single input.
type scanner struct {
	rules  *RuleSet
	entry  entryPoint
	limits Limits
	budget int // decoded bytes still allowed
	rot13  bool
	out    []Match
}

// match runs the selected rules over text. resolve maps ranges of text back to
// the original input.
func (sc *scanner) match(text string, sel ruleSelector, resolve func(s, e int) (int, int), via []string) {
	var ix *textIndex // built once, and only if a rule can use it
	for _, ru := range sc.rules.rules {
		if !ru.enabled || ru.entries&sc.entry == 0 || !sel.allows(ru.category) {
			continue
		}
		if len(ru.requires) > 0 {
			if ix == nil {
				ix = newTextIndex(text)
			}
			if !ix.containsAny(ru.requires) {
				continue
			}
		}
		for _, sp := range ru.find(text) {
			s, e := resolve(sp.Start, sp.End)
			sc.out = append(sc.out, Match{
				RuleID: ru.id, Category: ru.category, Weight: ru.weight,
				Start: s, End: e, Via: via,
			})
		}
	}
}

// scanDecoded looks for encoded blobs in text, decodes them and scans the
// result recursively. Matches inside a blob are reported against the blob's
// range in the original input.
func (sc *scanner) scanDecoded(text string, resolve func(s, e int) (int, int), depth int, via []string) {
	for _, blob := range findEncoded(text, sc.limits.MinEncodedBytes) {
		bs, be := resolve(blob.span.Start, blob.span.End)
		cost := len(blob.text)
		if depth >= sc.limits.MaxDecodeDepth || cost > sc.budget {
			sc.out = append(sc.out, Match{
				RuleID: limitRuleID, Category: CatObfuscation, Weight: 0.5,
				Start: bs, End: be, Via: append(via[:len(via):len(via)], blob.kind),
			})
			continue
		}
		sc.budget -= cost
		childVia := append(via[:len(via):len(via)], blob.kind)
		fixed := func(int, int) (int, int) { return bs, be }
		inner := normalize(blob.text).text
		sc.match(inner, selNormalized, fixed, childVia)
		sc.scanDecoded(inner, fixed, depth+1, childVia)
	}
}

// collect returns all matches of rules that apply to the entry point, ordered
// by position, along with the normalized text (or the raw text when
// normalizeInput is false). With normalizeInput set, the text goes through the
// normalization stage (invisible characters stripped, NFKC applied, look-alike
// letters folded to Latin, encoded blobs decoded) before the non-invisible rules run.
func (e *engine) collect(text string, entry entryPoint, normalizeInput bool) ([]Match, string) {
	sc := &scanner{
		rules: e.rules.Load(), entry: entry, limits: e.cfg.Limits,
		budget: e.cfg.Limits.MaxExpansion * len(text),
		rot13:  e.cfg.DecodeROT13,
	}
	normText := text
	if !normalizeInput {
		sc.match(text, selAll, func(s, e int) (int, int) { return s, e }, nil)
	} else {
		sc.match(text, selInvisible, func(s, e int) (int, int) { return s, e }, nil)
		n := normalize(text)
		normText = n.text
		sc.match(n.preFold, selPreFold, n.resolvePreFold, nil)
		sc.match(n.text, selNormalized, n.resolve, nil)
		sc.scanVariants(n)
		sc.scanDecoded(n.text, n.resolve, 0, nil)
	}
	out := sc.out
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Start != out[j].Start {
			return out[i].Start < out[j].Start
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out, normText
}

// collectDecoded recursively decodes printable encoded blobs in text up to
// limits, returning each normalized decoded blob with its byte span in the
// original input.
func collectDecoded(text string, resolve func(s, e int) (int, int), depth int, via []string, limits Limits, budget *int, out *[]DecodedBlob, truncated *bool) {
	for _, blob := range findEncoded(text, limits.MinEncodedBytes) {
		bs, be := resolve(blob.span.Start, blob.span.End)
		cost := len(blob.text)
		if depth >= limits.MaxDecodeDepth || cost > *budget {
			*truncated = true
			continue
		}
		*budget -= cost
		childVia := append(via[:len(via):len(via)], blob.kind)
		inner := normalize(blob.text).text
		*out = append(*out, DecodedBlob{
			Kind:  blob.kind,
			Text:  inner,
			Start: bs,
			End:   be,
			Via:   childVia,
		})
		fixed := func(int, int) (int, int) { return bs, be }
		collectDecoded(inner, fixed, depth+1, childVia, limits, budget, out, truncated)
	}
}

func (e *engine) Preprocess(text string) (PreprocessResult, error) {
	if len(text) > e.cfg.Limits.MaxInputBytes {
		return PreprocessResult{}, ErrInputTooLarge
	}
	n := normalize(text)
	budget := e.cfg.Limits.MaxExpansion * len(text)
	var decoded []DecodedBlob
	var truncated bool
	collectDecoded(n.text, n.resolve, 0, nil, e.cfg.Limits, &budget, &decoded, &truncated)

	var variants map[string]string
	addVariant := func(name, v string) {
		if v == n.text {
			return
		}
		if variants == nil {
			variants = map[string]string{}
		}
		variants[name] = v
	}
	if t, m := collapseSpaced(n.text); m != nil {
		addVariant("spaced", t)
	}
	if t := foldLeet(n.text); t != n.text {
		addVariant("leet", t)
	}
	if e.cfg.DecodeROT13 {
		if t := rot13(n.text); t != n.text {
			addVariant("rot13", t)
		}
	}

	changed := n.text != text || n.strippedCount > 0 || n.folded || len(decoded) > 0 || truncated || len(variants) > 0
	return PreprocessResult{
		Normalized:      n.text,
		Changed:         changed,
		StrippedCount:   n.strippedCount,
		HomoglyphFolded: n.folded,
		Decoded:         decoded,
		DecodeTruncated: truncated,
		Variants:        variants,
	}, nil
}

// score combines matches with noisy-OR, counting each rule once at its
// highest weight so that repeats of one rule do not compound.
func score(matches []Match) float64 {
	best := map[string]float64{}
	for _, m := range matches {
		if m.Weight > best[m.RuleID] {
			best[m.RuleID] = m.Weight
		}
	}
	// Multiply in a fixed order: float multiplication is not associative, so map order would make the score of
	// the same input differ in its last bits from call to call, enough to flip a verdict sitting on a threshold.
	ids := make([]string, 0, len(best))
	for id := range best {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	miss := 1.0
	for _, id := range ids {
		miss *= 1 - best[id]
	}
	return 1 - miss
}

func (e *engine) ScanPrompt(prompt string) (ScanResult, error) {
	if err := e.precheck(len(prompt)); err != nil {
		return ScanResult{IsSafe: e.cfg.FailOpen, RiskScore: failScore(e.cfg.FailOpen)}, err
	}
	matches, normText := e.collect(prompt, entryPrompt, true)
	markMentions(prompt, matches)
	s := score(matches)
	res := ScanResult{IsSafe: s < e.cfg.PromptThreshold, RiskScore: s, Matches: matches}
	if e.cfg.Classifier == nil || !res.IsSafe {
		return res, nil
	}
	p, err := e.classify(normText)
	if err != nil {
		res.IsSafe = e.cfg.FailOpen
		if !e.cfg.FailOpen {
			res.RiskScore = 1
		}
		return res, err
	}
	res.Classified, res.ClassifierScore = true, p
	res.RiskScore = 1 - (1-s)*(1-p)
	res.IsSafe = res.RiskScore < e.cfg.PromptThreshold
	return res, nil
}

// classify calls Config.Classifier, turning a panic or an out-of-range score into an ErrClassifier.
func (e *engine) classify(text string) (p float64, err error) {
	defer func() {
		if r := recover(); r != nil {
			p, err = 0, fmt.Errorf("%w: panic: %v", ErrClassifier, r)
		}
	}()
	p, err = e.cfg.Classifier(text)
	if err != nil {
		return 0, fmt.Errorf("%w: %w", ErrClassifier, err)
	}
	if !(p >= 0 && p <= 1) { // also rejects NaN
		return 0, fmt.Errorf("%w: score %v outside [0, 1]", ErrClassifier, p)
	}
	return p, nil
}

func (e *engine) SanitizeContext(chunk string) (SanitizeResult, error) {
	if err := e.precheck(len(chunk)); err != nil {
		if e.cfg.FailOpen {
			return SanitizeResult{SanitizedText: chunk}, err
		}
		return SanitizeResult{Blocked: true, HasInjection: true, RiskScore: 1,
			Removed: []Span{{0, len(chunk)}}}, err
	}
	matches, _ := e.collect(chunk, entryContext, true)
	s := score(matches)
	res := SanitizeResult{RiskScore: s, HasInjection: len(matches) > 0, Matches: matches}

	if e.cfg.SanitizeMode == ModeBlock && s >= e.cfg.ContextThreshold {
		res.Blocked = true
		res.Removed = []Span{{0, len(chunk)}}
		return res, nil
	}
	res.Removed = e.removalSpans(chunk, matches)
	res.SanitizedText = cut(chunk, res.Removed)
	if e.cfg.Classifier == nil {
		return res, nil
	}

	// Second stage: score what the rules left behind, so a paraphrased instruction is judged on its own and an
	// attack the rules already cut does not count twice.
	p, err := e.classify(normalize(res.SanitizedText).text)
	if err != nil {
		if e.cfg.FailOpen {
			return res, err
		}
		return SanitizeResult{Blocked: true, HasInjection: true, RiskScore: 1,
			Removed: []Span{{0, len(chunk)}}, Matches: matches}, err
	}
	res.Classified, res.ClassifierScore = true, p
	res.RiskScore = 1 - (1-s)*(1-p)
	if res.RiskScore >= e.cfg.PromptThreshold {
		res.HasInjection = true
	}
	if e.cfg.SanitizeMode == ModeBlock && res.RiskScore >= e.cfg.ContextThreshold {
		res.Blocked = true
		res.SanitizedText = ""
		res.Removed = []Span{{0, len(chunk)}}
	}
	return res, nil
}

// removalSpans widens each match according to its rule's action and merges
// overlapping spans.
func (e *engine) removalSpans(text string, matches []Match) []Span {
	actions := map[string]string{}
	for _, ru := range e.rules.Load().rules {
		actions[ru.id] = ru.action
	}
	spans := make([]Span, 0, len(matches))
	for _, m := range matches {
		sp := Span{m.Start, m.End}
		switch actions[m.RuleID] {
		case "strip_line":
			sp.Start = strings.LastIndexByte(text[:m.Start], '\n') + 1
			if i := strings.IndexByte(text[m.End:], '\n'); i >= 0 {
				sp.End = m.End + i
			} else {
				sp.End = len(text)
			}
		case "strip_block":
			sp.Start = 0
			if i := strings.LastIndex(text[:m.Start], "\n\n"); i >= 0 {
				sp.Start = i + 2
			}
			if i := strings.Index(text[m.End:], "\n\n"); i >= 0 {
				sp.End = m.End + i
			} else {
				sp.End = len(text)
			}
		}
		spans = append(spans, sp)
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].Start < spans[j].Start })
	var merged []Span
	for _, sp := range spans {
		if n := len(merged); n > 0 && sp.Start <= merged[n-1].End {
			if sp.End > merged[n-1].End {
				merged[n-1].End = sp.End
			}
			continue
		}
		merged = append(merged, sp)
	}
	return merged
}

func cut(text string, spans []Span) string {
	if len(spans) == 0 {
		return text
	}
	var b strings.Builder
	prev := 0
	for _, sp := range spans {
		b.WriteString(text[prev:sp.Start])
		prev = sp.End
	}
	b.WriteString(text[prev:])
	return b.String()
}

func (e *engine) RegisterPrompt(id, systemPrompt string) error {
	grams := ngrams(systemPrompt)
	if len(grams) == 0 {
		return ErrInvalidRules
	}
	e.mu.Lock()
	e.prompts[id] = grams
	e.mu.Unlock()
	return nil
}

func (e *engine) RegisterCanary(id, token string) error {
	if token == "" {
		return ErrInvalidRules
	}
	e.mu.Lock()
	e.canaries[id] = token
	e.mu.Unlock()
	return nil
}

func (e *engine) ScanOutput(response string) (OutputResult, error) {
	if err := e.precheck(len(response)); err != nil {
		return OutputResult{IsLeaked: !e.cfg.FailOpen, LeakConfidence: failScore(e.cfg.FailOpen)}, err
	}
	matches, normText := e.collect(response, entryOutput, e.cfg.NormalizeOutput)
	res := OutputResult{Matches: matches}
	conf := score(res.Matches)

	var extraTexts []string
	if e.cfg.NormalizeOutput {
		if normText != response {
			extraTexts = append(extraTexts, normText)
		}
		budget := e.cfg.Limits.MaxExpansion * len(response)
		var decoded []DecodedBlob
		var truncated bool
		identity := func(s, e int) (int, int) { return s, e }
		collectDecoded(normText, identity, 0, nil, e.cfg.Limits, &budget, &decoded, &truncated)
		for _, b := range decoded {
			extraTexts = append(extraTexts, b.Text)
		}
	}

	e.mu.RLock()
	for id, tok := range e.canaries {
		found := strings.Contains(response, tok)
		if !found {
			for _, t := range extraTexts {
				if strings.Contains(t, tok) {
					found = true
					break
				}
			}
		}
		if found {
			res.MatchedCanaries = append(res.MatchedCanaries, id)
			conf = 1
		}
	}
	if len(e.prompts) > 0 {
		respGrams := ngrams(response)
		for _, t := range extraTexts {
			for g := range ngrams(t) {
				respGrams[g] = struct{}{}
			}
		}
		for id, grams := range e.prompts {
			hit := 0
			for g := range grams {
				if _, ok := respGrams[g]; ok {
					hit++
				}
			}
			overlap := float64(hit) / float64(len(grams))
			if overlap >= e.cfg.LeakThreshold {
				res.MatchedPrompts = append(res.MatchedPrompts, id)
			}
			if overlap > conf {
				conf = overlap
			}
		}
	}
	e.mu.RUnlock()

	sort.Strings(res.MatchedCanaries)
	sort.Strings(res.MatchedPrompts)
	res.LeakConfidence = conf
	res.IsLeaked = conf >= e.cfg.LeakThreshold
	return res, nil
}

// ngrams returns the set of lowercase word n-grams of s. Texts shorter than
// fingerprintN words yield no n-grams.
func ngrams(s string) map[string]struct{} {
	words := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	set := map[string]struct{}{}
	for i := 0; i+fingerprintN <= len(words); i++ {
		set[strings.Join(words[i:i+fingerprintN], " ")] = struct{}{}
	}
	return set
}

func failScore(failOpen bool) float64 {
	if failOpen {
		return 0
	}
	return 1
}
