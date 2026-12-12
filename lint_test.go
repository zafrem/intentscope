package promptscope

import (
	"strings"
	"testing"
)

func TestBuiltinPacksLintClean(t *testing.T) {
	packs := map[string][]byte{"baseline": baselineJSON, "english-only": englishOnlyJSON}
	for n, d := range langPacks {
		packs[n] = d
	}
	for name, data := range packs {
		problems, err := LintRules(data)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, p := range problems {
			t.Errorf("%s: %s", name, p)
		}
	}
}

// IDs from different built-in packs must not collide: MergeRules would let one silently replace the other.
func TestBuiltinPackIDsDoNotCollide(t *testing.T) {
	owner := map[string]string{}
	for _, name := range BuiltinPackNames {
		rs, err := BuiltinPack(name)
		if err != nil {
			t.Fatal(err)
		}
		for _, r := range rs.rules {
			if prev, dup := owner[r.id]; dup {
				t.Errorf("rule %s is defined by both %s and %s", r.id, prev, name)
			}
			owner[r.id] = name
		}
	}
}

func TestLintFindsProblems(t *testing.T) {
	const bad = `{"version":"1","pack":"badpack","rules":[
	 {"id":"BAD-001","category":"instruction_override","applies_to":["prompt"],"kind":"regex","patterns":["(?i)ignore.*instructions","a?","(?i)\\bforget\\b.{0,500}\\brules\\b","<!--.*?-->"],"weight":0.8},
	 {"id":"BAD-002","category":"instruction_override","applies_to":["prompt"],"kind":"literal","patterns":["hi","ignore all","ignore all rules","ignore all","DO IT NOW"],"weight":0.01,"description":"x"},
	 {"id":"OTH-001","category":"instruction_override","applies_to":["prompt"],"kind":"literal","patterns":["some phrase"],"weight":0.5,"description":"x"}]}`
	problems, err := LintRules([]byte(bad))
	if err != nil {
		t.Fatal(err)
	}
	all := strings.Join(problems, "\n")
	for _, want := range []string{
		"BAD-001: no description",
		"unbounded wildcard",
		`regex "a?" matches the empty string`,
		"wildcard gap wider than 100",
		`BAD-002: literal "hi" is shorter`,
		`duplicate pattern "ignore all"`,
		"BAD-002: weight 0.01 is too low",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("lint missed %q in:\n%s", want, all)
		}
	}
	if _, err := LintRules([]byte(`{"version":"1","rules":[]}`)); err == nil {
		t.Error("a file that does not load must return an error")
	}
}
