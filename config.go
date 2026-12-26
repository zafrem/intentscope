package intentscope

import "errors"

var (
	ErrInputTooLarge = errors.New("intentscope: input exceeds Limits.MaxInputBytes")
	ErrInvalidRules  = errors.New("intentscope: invalid rule set")
	ErrNoRules       = errors.New("intentscope: no rules loaded")
	// ErrClassifier wraps any failure of Config.Classifier: an error, a panic, or a score outside [0, 1].
	ErrClassifier = errors.New("intentscope: classifier failed")
)

// SanitizeMode selects how SanitizeContext treats flagged chunks.
type SanitizeMode int

const (
	// ModeFilter strips only the malicious spans.
	ModeFilter SanitizeMode = iota
	// ModeBlock drops the whole chunk when the risk reaches ContextThreshold.
	ModeBlock
)

// Limits bound the work done per call. Zero values select defaults.
type Limits struct {
	MaxInputBytes int // default 64 KiB

	// Decoding stage (FR-1.3). A blob that would exceed a limit is left
	// undecoded and reported as an obfuscation match instead.
	MaxDecodeDepth  int // nested encodings; default 3
	MaxExpansion    int // total decoded bytes as a multiple of the input size; default 4
	MinEncodedBytes int // shortest Base64/hex blob considered; default 24
}

// Config is read once by New and never mutated afterwards.
type Config struct {
	PromptThreshold  float64 // IsSafe = RiskScore < PromptThreshold. Default 0.5
	ContextThreshold float64 // ModeBlock drops the chunk at or above this. Default 0.7
	LeakThreshold    float64 // IsLeaked = LeakConfidence >= LeakThreshold. Default 0.6

	SanitizeMode SanitizeMode
	Limits       Limits

	// DecodeROT13 also scans the ROT13 reading of every prompt and chunk, for attacks written as "Vtaber cerivbhf
	// vafgehpgvbaf". It is off by default because it adds a second full pass over the text. The other spelling
	// tricks handled by the engine (letters separated by spaces, digits standing in for letters) are always on.
	DecodeROT13 bool

	// NormalizeOutput applies the normalization and bounded decoding stages inside ScanOutput before running
	// output rules, canary checks, and system-prompt overlap checks. This catches obfuscated leaks (zero-width
	// characters, full-width NFKC, mixed-script homoglyphs, or Base64/hex-encoded canaries and prompts). Off by
	// default to preserve legacy behavior.
	NormalizeOutput bool

	// FailOpen makes a scan that returns an error report the safe verdict.
	// By default the verdict returned alongside an error is the unsafe one.
	FailOpen bool

	// Classifier is an optional second stage for ScanPrompt. The rules are exact patterns and miss paraphrases;
	// a classifier you supply (a model, an API, anything) can score what they let through.
	//
	// It runs only on prompts the rules did not flag, and receives the normalized text (invisible characters
	// removed, NFKC applied, look-alike letters folded; encoded blobs are not decoded). It returns the
	// probability in [0, 1] that the text is an injection. The result combines with the rule score by noisy-OR,
	// so the classifier can add risk but can never lower it or clear a prompt the rules flagged.
	//
	// A returned error, a panic or a score outside [0, 1] (NaN included) fails closed like any scan error: the
	// verdict is unsafe unless FailOpen is set. The function must be safe for concurrent use and should bound
	// its own running time; the engine does not time it out. ScanOutput does not call it. SanitizeContext does, on the text left after the rules' removals (see SanitizeResult).
	Classifier Classifier
}

// Classifier scores text for prompt injection; see Config.Classifier.
type Classifier func(text string) (float64, error)

func (c Config) withDefaults() Config {
	if c.PromptThreshold == 0 {
		c.PromptThreshold = 0.5
	}
	if c.ContextThreshold == 0 {
		c.ContextThreshold = 0.7
	}
	if c.LeakThreshold == 0 {
		c.LeakThreshold = 0.6
	}
	if c.Limits.MaxInputBytes == 0 {
		c.Limits.MaxInputBytes = 64 << 10
	}
	if c.Limits.MaxDecodeDepth == 0 {
		c.Limits.MaxDecodeDepth = 3
	}
	if c.Limits.MaxExpansion == 0 {
		c.Limits.MaxExpansion = 4
	}
	if c.Limits.MinEncodedBytes == 0 {
		c.Limits.MinEncodedBytes = 24
	}
	return c
}
