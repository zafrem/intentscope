package promptscope

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"unicode/utf8"
)

// Lint limits. A regex gap wider than lintMaxGap characters makes a pattern match across unrelated sentences.
const (
	lintMaxGap     = 100
	lintMinLiteral = 4 // runes; shorter literals match inside ordinary words
)

// LintRules checks a JSON rule file for problems LoadRules accepts but that cause trouble in production. It returns
// one message per problem, each starting with the rule ID, sorted; an empty slice means the file is clean. An error
// is returned only if the file does not load at all (the same errors as LoadRules).
//
// Beyond what loading checks, it flags: a missing description; a regex that matches the empty string (it would hit
// every input); an unbounded greedy gap (".*", ".+") or a gap wider than 100 characters; literal patterns shorter
// than four characters; duplicate patterns; and weights so low (under 0.05) that the rule can never change a
// verdict on its own. A lazy ".*?" is allowed because it is normally bounded by delimiters, as in "<!--.*?-->".
//
// Go regular expressions run in linear time, so catastrophic backtracking is not one of the checks.
func LintRules(data []byte) ([]string, error) {
	if _, err := LoadRules(bytes.NewReader(data)); err != nil {
		return nil, err
	}
	var rf ruleFile
	if err := json.Unmarshal(data, &rf); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidRules, err)
	}
	var out []string
	add := func(id, format string, args ...any) { out = append(out, id+": "+fmt.Sprintf(format, args...)) }

	for _, r := range rf.Rules {
		if strings.TrimSpace(r.Description) == "" {
			add(r.ID, "no description (say what the rule is for and why it is weighted as it is)")
		}
		if r.Weight < 0.05 {
			add(r.ID, "weight %v is too low to affect a verdict", r.Weight)
		}
		seen := map[string]bool{}
		for _, p := range r.Patterns {
			if seen[p] {
				add(r.ID, "duplicate pattern %q", p)
			}
			seen[p] = true
		}
		switch r.Kind {
		case "literal":
			lintLiterals(r, add)
		case "regex":
			for _, p := range r.Patterns {
				lintRegex(r.ID, p, add)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func lintLiterals(r ruleSpec, add func(id, format string, args ...any)) {
	for _, p := range r.Patterns {
		if utf8.RuneCountInString(p) < lintMinLiteral {
			add(r.ID, "literal %q is shorter than %d characters and will match inside ordinary words", p, lintMinLiteral)
		}
	}
}

func lintRegex(id, pattern string, add func(id, format string, args ...any)) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return // LoadRules already rejected it
	}
	if re.MatchString("") {
		add(id, "regex %q matches the empty string, so it matches every input", pattern)
	}
	tree, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return
	}
	var walk func(*syntax.Regexp)
	walk = func(n *syntax.Regexp) {
		switch n.Op {
		case syntax.OpStar, syntax.OpPlus:
			if isAny(n.Sub[0]) && n.Flags&syntax.NonGreedy == 0 {
				add(id, "regex %q has an unbounded wildcard; bound it, e.g. .{0,20}", pattern)
			}
		case syntax.OpRepeat:
			if isAny(n.Sub[0]) && (n.Max < 0 || n.Max > lintMaxGap) {
				add(id, "regex %q has a wildcard gap wider than %d characters", pattern, lintMaxGap)
			}
		}
		for _, s := range n.Sub {
			walk(s)
		}
	}
	walk(tree)
}

func isAny(n *syntax.Regexp) bool { return n.Op == syntax.OpAnyChar || n.Op == syntax.OpAnyCharNotNL }
