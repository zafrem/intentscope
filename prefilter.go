package promptscope

import (
	"regexp/syntax"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The prefilter avoids running a regular expression over text that cannot match it. For each rule it keeps a set of
// substrings of which every match must contain at least one: the rule's own "requires" list, or else one derived from
// the pattern. The text is indexed once (the trigrams it contains), so testing a rule costs almost nothing.
//
// Comparison ignores ASCII case. A derived set holds no character whose other case forms are outside ASCII; the two
// non-ASCII characters that fold to ASCII letters (U+017F and U+212A) switch the prefilter off for that text.

const (
	minLiteral  = 3   // bytes; also the length of the indexed grams
	maxExact    = 64  // strings tracked while expanding alternatives inside a concatenation
	maxLiterals = 256 // a larger set is not worth testing
	gramBits    = 1 << 16
)

type textIndex struct {
	text  string // ASCII-lowercased
	grams [gramBits / 64]uint64
	all   bool // the text cannot be filtered
}

func gramHash(a, b, c byte) uint32 {
	return ((uint32(a) | uint32(b)<<8 | uint32(c)<<16) * 2654435761) >> 16
}

func lowerByte(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

func newTextIndex(text string) *textIndex {
	if strings.Contains(text, "ſ") || strings.Contains(text, "K") {
		return &textIndex{all: true}
	}
	b := []byte(text)
	for i, c := range b {
		b[i] = lowerByte(c)
	}
	ix := &textIndex{text: string(b)}
	for i := 0; i+minLiteral <= len(b); i++ {
		h := gramHash(b[i], b[i+1], b[i+2])
		ix.grams[h/64] |= 1 << (h % 64)
	}
	return ix
}

// containsAny reports whether the text may contain any of the lowercase literals.
func (ix *textIndex) containsAny(literals []string) bool {
	if ix.all {
		return true
	}
next:
	for _, l := range literals {
		for i := 0; i+minLiteral <= len(l); i++ {
			h := gramHash(l[i], l[i+1], l[i+2])
			if ix.grams[h/64]&(1<<(h%64)) == 0 {
				continue next
			}
		}
		if strings.Contains(ix.text, l) {
			return true
		}
	}
	return false
}

// requiredLiterals returns a set of which every match of pattern contains at least one, or nil if none is known.
func requiredLiterals(pattern string) []string {
	re, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil
	}
	return analyze(re).best()
}

// literalInfo describes what a sub-expression matches.
type literalInfo struct {
	exact []string // every string it can match; nil if unknown or too many
	req   []string // any-of set that every match contains; nil if unknown
}

// best is the more selective of the two sets.
func (li literalInfo) best() []string { return better(li.req, usable(li.exact)) }

// usable turns a set of strings into a filter: every one must be long enough, and a string that contains another
// one adds nothing.
func usable(set []string) []string {
	if len(set) == 0 {
		return nil
	}
	s := slices.Clone(set)
	slices.SortFunc(s, func(a, b string) int {
		if len(a) != len(b) {
			return len(a) - len(b)
		}
		return strings.Compare(a, b)
	})
	if len(s[0]) < minLiteral {
		return nil
	}
	out := s[:0]
next:
	for _, v := range s {
		for _, kept := range out {
			if strings.Contains(v, kept) {
				continue next
			}
		}
		out = append(out, v)
	}
	if len(out) > maxLiterals {
		return nil
	}
	return out
}

// better prefers the set whose shortest literal is longer, then the smaller set. Both are sorted by length.
func better(a, b []string) []string {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	case len(b[0]) > len(a[0]) || len(b[0]) == len(a[0]) && len(b) < len(a):
		return b
	}
	return a
}

// safeRune reports whether a case-insensitive match of r can be found by ASCII case folding.
func safeRune(r rune) bool { return r < utf8.RuneSelf || unicode.SimpleFold(r) == r }

func foldRune(r rune) rune {
	if r < utf8.RuneSelf {
		return rune(lowerByte(byte(r)))
	}
	return r
}

func analyze(re *syntax.Regexp) literalInfo {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpBeginLine, syntax.OpEndLine, syntax.OpBeginText, syntax.OpEndText,
		syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return literalInfo{exact: []string{""}}
	case syntax.OpLiteral:
		var run, longest []rune
		whole := true
		for _, r := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 && !safeRune(r) {
				whole, run = false, nil
				continue
			}
			run = append(run, foldRune(r))
			if len(string(run)) > len(string(longest)) {
				longest = slices.Clone(run)
			}
		}
		if whole {
			return literalInfo{exact: []string{string(longest)}}
		}
		return literalInfo{req: usable([]string{string(longest)})}
	case syntax.OpCharClass:
		var set []string
		n := 0
		for i := 0; i+1 < len(re.Rune); i += 2 {
			if n += int(re.Rune[i+1]-re.Rune[i]) + 1; n > 8 {
				return literalInfo{}
			}
			for r := re.Rune[i]; r <= re.Rune[i+1]; r++ {
				if r == 'ſ' || r == 'K' {
					continue // covered by the textIndex.all fallback
				}
				if !safeRune(r) {
					return literalInfo{}
				}
				set = append(set, string(foldRune(r)))
			}
		}
		slices.Sort(set)
		return literalInfo{exact: slices.Compact(set)}
	case syntax.OpCapture:
		return analyze(re.Sub[0])
	case syntax.OpQuest:
		if sub := analyze(re.Sub[0]); sub.exact != nil && len(sub.exact) < maxExact {
			return literalInfo{exact: append(slices.Clone(sub.exact), "")}
		}
	case syntax.OpPlus:
		return literalInfo{req: analyze(re.Sub[0]).best()}
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return literalInfo{req: analyze(re.Sub[0]).best()}
		}
	case syntax.OpConcat:
		// Expand adjacent exact parts together, so that "f(oo|ar)" (which is how the parser stores "foo|far")
		// still yields whole words.
		run, whole := []string{""}, true
		var req []string
		for _, s := range re.Sub {
			li := analyze(s)
			if li.exact != nil && len(run)*len(li.exact) <= maxExact {
				product := make([]string, 0, len(run)*len(li.exact))
				for _, a := range run {
					for _, b := range li.exact {
						product = append(product, a+b)
					}
				}
				run = product
				continue
			}
			whole = false
			req = better(better(req, usable(run)), li.req)
			if li.exact != nil {
				run = li.exact
			} else {
				run = []string{""}
			}
		}
		if whole {
			return literalInfo{exact: run}
		}
		return literalInfo{req: better(req, usable(run))}
	case syntax.OpAlternate:
		var exact, req []string
		allExact, allReq := true, true
		for _, s := range re.Sub {
			li := analyze(s)
			if li.exact == nil {
				allExact = false
			} else {
				exact = append(exact, li.exact...)
			}
			if b := li.best(); b == nil {
				allReq = false
			} else {
				req = append(req, b...)
			}
		}
		out := literalInfo{}
		if allExact && len(exact) <= maxExact {
			out.exact = exact
		}
		if allReq {
			out.req = usable(req)
		}
		return out
	}
	return literalInfo{}
}
