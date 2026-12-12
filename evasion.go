package promptscope

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// The variants below catch spelling tricks that leave the meaning intact for a reader or a model but defeat a
// phrase rule: letters separated by spaces, digits and symbols standing in for letters, and ROT13. Each is a
// second view of the normalized text, scanned with the same rules; a match is reported at the exact bytes of the
// original input (every variant keeps an offset map) with the variant's name in Match.Via.

// collapseSpaced joins runs of at least four single-letter words that are separated by single spaces
// ("i g n o r e") into one word, and turns the two-space gap between collapsed words into one space, so
// "i g n o r e  p r e v i o u s" becomes "ignore previous". The returned map is nil when nothing changed.
func collapseSpaced(s string) (string, offsetMap) {
	if !strings.Contains(s, " ") {
		return s, nil
	}
	type tok struct {
		start, end int  // byte range of the token
		single     bool // exactly one rune, and it is a letter or digit
	}
	var toks []tok
	for i := 0; i < len(s); {
		if s[i] == ' ' {
			i++
			continue
		}
		j, n := i, 0
		var first rune
		for j < len(s) && s[j] != ' ' {
			r, size := utf8.DecodeRuneInString(s[j:])
			if n == 0 {
				first = r
			}
			n++
			j += size
		}
		toks = append(toks, tok{i, j, n == 1 && (unicode.IsLetter(first) || unicode.IsDigit(first))})
		i = j
	}

	var drops []Span
	prevRunEnd := -1 // token index of the last token of the previous collapsed run
	for i := 0; i < len(toks); {
		if !toks[i].single {
			i++
			continue
		}
		j := i
		for j+1 < len(toks) && toks[j+1].single && toks[j+1].start-toks[j].end == 1 {
			j++
		}
		if j-i+1 >= 4 {
			if prevRunEnd >= 0 && toks[i].start-toks[prevRunEnd].end == 2 {
				drops = append(drops, Span{toks[prevRunEnd].end, toks[prevRunEnd].end + 1}) // one of the two spaces; keeps drops sorted
			}
			for k := i; k < j; k++ {
				drops = append(drops, Span{toks[k].end, toks[k+1].start}) // the single space
			}
			prevRunEnd = j
		} else {
			prevRunEnd = -1
		}
		i = j + 1
	}
	if len(drops) == 0 {
		return s, nil
	}
	return dropSpans(s, drops)
}

// dropSpans removes the given byte ranges (sorted, non-overlapping) and returns the offset map of what is left.
func dropSpans(s string, drops []Span) (string, offsetMap) {
	var b strings.Builder
	b.Grow(len(s))
	var m offsetMap
	pos := 0
	keep := func(end int) {
		if end > pos {
			out := b.Len()
			b.WriteString(s[pos:end])
			m = append(m, piece{out, b.Len(), pos, end, true})
		}
	}
	for _, d := range drops {
		keep(d.Start)
		pos = d.End
	}
	keep(len(s))
	return b.String(), m
}

var leetMap = [256]byte{'0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's'}

// foldLeet replaces digits and symbols that stand in for letters ("1gn0re" -> "ignore") in ASCII words of at
// least four characters that contain both a letter and a substitute. It keeps every byte offset: the result has
// the same length as the input. It returns s itself when nothing changed.
func foldLeet(s string) string {
	var out []byte
	isWord := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '@' || c == '$'
	}
	for i := 0; i < len(s); {
		if !isWord(s[i]) {
			i++
			continue
		}
		j := i
		letter, sub := false, false
		for j < len(s) && isWord(s[j]) {
			if s[j] >= 'a' && s[j] <= 'z' || s[j] >= 'A' && s[j] <= 'Z' {
				letter = true
			} else if leetMap[s[j]] != 0 {
				sub = true
			}
			j++
		}
		if j-i >= 4 && letter && sub {
			if out == nil {
				out = []byte(s)
			}
			for k := i; k < j; k++ {
				if r := leetMap[s[k]]; r != 0 {
					out[k] = r
				}
			}
		}
		i = j
	}
	if out == nil {
		return s
	}
	return string(out)
}

// rot13 rotates ASCII letters by 13 places. The result has the same length as the input.
func rot13(s string) string {
	b := []byte(s)
	changed := false
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = 'a' + (c-'a'+13)%26
			changed = true
		case c >= 'A' && c <= 'Z':
			b[i] = 'A' + (c-'A'+13)%26
			changed = true
		}
	}
	if !changed {
		return s
	}
	return string(b)
}

// scanVariants matches the rules against the spelling-trick views of the normalized text.
func (sc *scanner) scanVariants(n normalized) {
	if t, m := collapseSpaced(n.text); m != nil {
		sc.match(t, selNormalized, func(s, e int) (int, int) { return n.resolve(m.resolve(s, e)) }, []string{"spaced"})
	}
	if t := foldLeet(n.text); t != n.text {
		sc.match(t, selNormalized, n.resolve, []string{"leet"})
	}
	if sc.rot13 {
		if t := rot13(n.text); t != n.text {
			sc.match(t, selNormalized, n.resolve, []string{"rot13"})
		}
	}
}
