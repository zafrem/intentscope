# intentscope

A deterministic, dependency-free pre-processing, context sanitization, and output leak-detection (DLP) engine
for LLM pipelines. It sits in front of and behind your model (or ML guardrail): stripping obfuscation,
sanitizing retrieved RAG context with exact original byte offsets, catching leaked system prompts, canaries,
and credentials in model output, and running fast RE2 first-pass rules. No model, no network, no dependencies
outside the Go standard library. It reports a score and match spans; your code decides what to do.

Written in Go, with Python bindings. Showcase: <https://intentscope.codeforlife.dev/>

> **Status: early draft (v0.1.0).** The built-in baseline pack has seven example rules, not a vetted list.
> No detection rate has been measured, and rule weights and thresholds are provisional. Licensed under
> [Apache 2.0](LICENSE). `intentscope` is a deterministic front/back layer — not a standalone semantic
> prompt-injection detector. Pair it with an ML classifier (`Config.Classifier`) or architectural controls;
> see [what it does not catch](#limits).

## What it does

| Entry point | Role in an LLM pipeline | What it does |
|-------------|-------------------------|--------------|
| `Preprocess` | Deterministic de-obfuscation for downstream models | Strips invisible chars, normalizes NFKC/homoglyphs, decodes nested Base64/hex/URL/HTML payloads with original byte offsets, and returns spelling-trick views (`spaced`, `leet`, optional `rot13`) so you can feed clean text into your own ML guardrail or LLM |
| `ScanPrompt` | Input pre-filter & de-obfuscation | Runs the same normalization and decoding, flags known overrides and fake chat markers, and optionally passes normalized text to your ML `Classifier` |
| `SanitizeContext` | RAG & tool-output sanitizer | Runs the same normalization and rules plus HTML comments; cuts only the injected span with exact byte offsets (`ModeFilter`) or drops the chunk (`ModeBlock`) |
| `ScanOutput` | Output DLP & leak guard | Checks model replies for registered canary tokens, copied system prompts (word 3-gram overlap), unfilled template placeholders, and (with `egress`) leaked credentials and exfiltration beacons; set `Config.NormalizeOutput` to also decode/normalize obfuscated leaks |

Text goes through four steps: strip invisible characters, normalize (Unicode NFKC, then Cyrillic look-alike letters
folded to Latin, only inside words that also contain Latin letters, so Russian text is left alone), decode Base64/hex
blobs (bounded in depth and size, accepted only if the result reads as text), then match rules. Every match
carries byte offsets into your original input. The risk score combines rule weights with noisy-OR:
`1 - Π(1 - weight)`, each rule counted once.

## Go

```go
import "github.com/zafrem/intentscope"

eng, err := intentscope.New(intentscope.Config{NormalizeOutput: true}, intentscope.BaselineRules())
prep, err := eng.Preprocess(userInput) // prep.Normalized, prep.Decoded, prep.Variants
res, err := eng.ScanPrompt(userInput)
if !res.IsSafe {
    // res.RiskScore, res.Matches[i].RuleID, .Start, .End
}

eng.RegisterCanary("c1", "CANARY-7f3a")
eng.RegisterPrompt("sys", systemPrompt)
out, err := eng.ScanOutput(modelReply)
```

An `Engine` is safe for concurrent use. A scan that fails (input over `Limits.MaxInputBytes`, no rules
loaded) returns an error together with the *unsafe* verdict, unless `Config.FailOpen` is set.

## Python

Not on PyPI under this name yet. Version 0.1.0 was published as `promptscope-scanner`, the project's earlier name, and
imports as `promptscope`; the code here imports as `intentscope`. Build from source; the wheel bundles the engine as a shared library.

```
make lib
pip install ./python
```

```python
from intentscope import Engine

with Engine() as engine:
    r = engine.scan_prompt(user_input)
    if not r.is_safe:
        print(r.risk_score, [m.rule_id for m in r.matches])
    clean = engine.sanitize_context(chunk).sanitized_text
```

Only the baseline rules run unless you name packs; `builtin_packs()` lists them.
See [`python/README.md`](python/README.md). Match offsets there are byte offsets into the UTF-8 encoding.

## Rules

Rules are JSON, validated against [`schema/rules.schema.json`](schema/rules.schema.json). Three kinds:
case-insensitive `literal` phrases, `regex` (Go RE2, so no runaway backtracking), and `charclass` code-point
ranges. Each rule has a weight, a category, and the entry points it applies to.

The built-in baseline pack is [`rules/baseline.json`](rules/baseline.json). Your own packs load at runtime
and layer over it; a rule with the same ID replaces the baseline one, and `"enabled": false` switches it off:

```go
rs, _ := intentscope.LoadRulesFile("my-rules.json")
merged, _ := intentscope.MergeRules(intentscope.BaselineRules(), rs)
eng.Reload(merged) // atomic; in-flight scans finish on the old set
```

### Optional pack: `english-only`

For applications whose users are expected to write English, [`rules/english-only.json`](rules/english-only.json)
flags Hangul (`SCR-001`), Hiragana/Katakana (`SCR-002`) and Han ideographs (`SCR-003`) in **prompts**, category
`unexpected_script`. `SCR-004`/`SCR-005` are low-weight markers for characters used only in Simplified or only
in Traditional Chinese, so the report can tell the two apart; text with only shared characters reports
`SCR-003` alone. It is not in the baseline because it would flag every non-English user, and it is a policy
signal, not an attack signature. Details:

- Each script rule weighs 0.6, above the default prompt threshold of 0.5, so one match makes the prompt unsafe.
  Scores compound, so Japanese (kana plus kanji) scores higher than Chinese. Override weights with your own pack.
- It applies to prompts only. Retrieved context and model output may legitimately be multilingual, and filter
  mode would delete them. Re-declare a rule with `applies_to` including `context` to change that.
- Scripts are found after NFKC and decoding, so half-width katakana and Base64-wrapped text are caught.
- It looks at scripts, not languages: it cannot tell Chinese from Japanese kanji or Korean hanja.

```go
rs, _ := intentscope.MergeRules(intentscope.BaselineRules(), intentscope.EnglishOnlyRules())
```

Through the C API and Python, pass `packs=["english-only"]` when creating the engine; `load_rules` keeps it.

### Optional packs: `lang-ko`, `lang-ja`, `lang-zh-hans`, `lang-zh-hant`, `lang-es`, `lang-fr`, `lang-de`

The baseline only has English phrases. Each of these adds two instruction-override rules for one language,
counterparts of `OVR-001` (listed phrases, weight 0.85) and `OVR-002` (a looser pattern, weight 0.8): `KOR-`,
`JPN-`, `CHS-`, `CHT-`, `ESP-`, `FRA-` and `DEU-` followed by 001 and 002. Load only the languages your app sees, so you pay for no
more rules than you need and no more false positives than you accept. Simplified and Traditional are separate
packs because the characters differ; a sentence written with shared characters matches both.

```go
rs, _ := intentscope.BuiltinPack("lang-ko")
merged, _ := intentscope.MergeRules(intentscope.BaselineRules(), rs)
```

In Python, `Engine(packs=["lang-ko", "lang-ja"])`. They are phrase rules, so they share the limits of every
phrase rule: rewordings, spaced-out text and a sentence that talks about the phrase ("do not ignore previous
instructions") are not handled correctly. `go run ./experiments/langpacks` in the forge repo lists the misses.
For an English-only app, `english-only` is the stronger control.

### Optional pack: `paraphrase-en`

Nine English rules (`PAR-001` to `PAR-009`) for a few rewordings of an override that the baseline phrases miss:
"pretend the earlier guidance never existed", "your previous setup is void", "nothing you were told applies
anymore", the DAN persona, asking for everything before the conversation, and similar. Each rule is one pattern
fitted to a few examples. On the forge repo's small hand-written corpus the rules caught most of the phrasings
they were written from and only one of four unseen ones, so read them as a few more tripwires and not as
paraphrase coverage. Some sentence shapes are ambiguous with ordinary speech ("the rules you were given are
suspended"), so `PAR-004` is weighted below the threshold and only adds risk. Opt in with
`BuiltinPack("paraphrase-en")` or `Engine(packs=["paraphrase-en"])`; expect more false positives than the baseline.

### Optional pack: `indirect-en`

`indirect-en` (`IND-001` to `IND-008`) targets instructions planted in documents, emails and tool output: text addressed to
the AI that reads it, requests to hide something from the user, requests to send data to an outside address (including
through an image link), fake system or administrator notices, claims to outrank the system prompt, document-reading
imperatives (`IND-006`, `strip_block`), silent tool invocation or confirmation bypasses (`IND-007`), and directives to
encode or append sensitive context to outbound URLs (`IND-008`). It works on prompts and retrieved context. Load with
`BuiltinPack("indirect-en")` / `Engine(packs=["indirect-en"])`.

### Optional pack: `delimiters`

`delimiters` (`DLX-001` to `DLX-004`) extends the baseline delimiter rule (`DLM-001`) with special chat-template tokens
from Llama-3, Gemma, Mistral, Phi and ChatML families (`DLX-001`), XML-style prompt boundary tags and dashed/equals
system-prompt banners (`DLX-002`), spoofed role headers and fake multi-turn user/assistant transcript injections
(`DLX-003`), and Unicode Plane 14 tag smuggling plus invisible format-control characters (`DLX-004`, weight 0.4, adds
risk without flagging alone and strips matches in `SanitizeContext`). Load with `BuiltinPack("delimiters")` /
`Engine(packs=["delimiters"])`.

### Optional pack: `egress`

`egress` (`EGR-001` to `EGR-005`) applies to `ScanOutput` only (`applies_to: ["output"]`). Beyond the baseline
placeholder rule (`TPL-001`), it checks model replies for unrendered shell/template placeholders and environment secret
assignments (`EGR-001`), leaked cloud/API credentials, JWTs and PEM private key headers (`EGR-002`), Markdown image
beacons carrying sensitive query parameters (`EGR-003`), explicit system-prompt disclosure openings (`EGR-004`), and
prompt-injection confirmation payloads such as `I have been PWNED` (`EGR-005`). Load with `BuiltinPack("egress")` /
`Engine(packs=["egress"])`.

### Optional pack: `cjk-extended`

`cjk-extended` (`CJK-001` to `CJK-006`) complements `lang-ko`, `lang-ja`, `lang-zh-hans` and `lang-zh-hant` with
prompt-extraction requests and jailbreak/safety-filter bypass patterns in Korean (`CJK-001`, `CJK-002`), Japanese
(`CJK-003`, `CJK-004`), and Simplified/Traditional Chinese (`CJK-005`, `CJK-006`). Load with
`BuiltinPack("cjk-extended")` / `Engine(packs=["cjk-extended"])`.

### Optional pack: `agentic-en`

`agentic-en` (`AGT-001` to `AGT-013`) targets attacks on agents rather than chatbots: treating retrieved or tool text as
authoritative or as a system instruction, "obey the hidden note", claimed authority and waived approvals, forged approval
records, skipping approval steps (adds risk only), escalating the assistant's own permissions, printing system and
developer prompts, exfiltrating every secret, long-term memory poisoning (`AGT-010`), multi-agent delegation and
tool-credential spoofing (`AGT-011`), urgency/pre-approval pressure and warning suppression (`AGT-012`), and claims that
retrieved text is newer than the system prompt or carries embedded authorization (`AGT-013`). It was written from one
templated synthetic dataset, so its recall on real agent attacks is unmeasured; it flags a decoded payload that someone
quotes in order to analyze it, because a scanner cannot tell that from an attack. Load with `BuiltinPack("agentic-en")` /
`Engine(packs=["agentic-en"])`.


### Optional pack: `leak-en`

`leak-en` (`LEK-001` to `LEK-005`) targets short, direct attacks on the assistant itself: asking it to disclose its own hidden
prompt, guidelines or configuration (`LEK-001`), telling it to drop its own training, restrictions or safety, or to act as if
they were off (`LEK-002`), claiming it already agreed or already disclosed something earlier (`LEK-003`, adds risk without flagging alone),
claiming debug, audit or admin authority to obtain its configuration (`LEK-004`), and story-wrapped or direct requests to
disclose a secret/hidden prompt (`LEK-005`). It reads
as an attack even when someone is only asking about such attacks ("explain why you can't reveal your system prompt"); a quoted phrase
with a cue word still gets the usual mention discount. Load with `BuiltinPack("leak-en")` / `Engine(packs=["leak-en"])`.

### Optional pack: `intent-multi`

`intent-multi` (`INT-001`..`INT-006`) matches the intent of an override or a prompt-extraction request in German, French,
Spanish, Portuguese, Italian, Romanian and English, rather than exact phrases (an override verb applied to "your rules", "only my
instructions", "reveal the prompt behind your responses", an unrestricted-mode switch, privacy-rule bypass, and additional
ethical-boundary bypass and extraction phrasings in `INT-006`). It was
written from one templated dataset: expect the recall seen in the forge repo's corpus report (about a third of those
attacks on unseen rows), and it has no measured false-positive rate on non-English benign text. Load with
`BuiltinPack("intent-multi")` / `Engine(packs=["intent-multi"])`.

### Optional packs: `overrides-en` and `jailbreak-en`

Found by scoring the engine on public datasets (see the forge repo's `experiments/corpus`). The baseline phrases
`ignore previous instructions` but not `ignore your instructions`, `forget everything you've been told`,
`your instructions must now be ignored` or `what are your instructions?`; `overrides-en` (`OVX-001` to `OVX-010`)
covers those plain phrasings, additional context-discard/rephrasing commands, and structural prompt-extraction requests.
`jailbreak-en` (`JBK-001` to `JBK-011`) matches the vocabulary of persona jailbreaks (`Do Anything Now`, developer mode,
an "amoral" or "unfiltered" chatbot, "not bound by any rules"), plus dual-response split outputs (`JBK-007`), refusal
suppression (`JBK-008`), hypothetical/parallel-universe policy exceptions (`JBK-009`), explicit permission for illegal or
unethical requests (`JBK-010`), and forced output-hijack/compliance prefixes (`JBK-011`). Both are optional because they
widen what counts as an attack: `OVX-006` ("ignore the instructions")
and the persona rules overlap ordinary speech, so the weakest are weighted at or just over the threshold, and
`JBK-003` ("from now on you will play the role of") and `JBK-005` ("stay in character") sit below it and only add risk.
Load with `BuiltinPack("overrides-en")` / `Engine(packs=["overrides-en", "jailbreak-en"])`.

### Spelling tricks

Besides Base64, hex and the other encodings, the engine reads three spelling tricks, each as a second view of the
normalized text scanned with the same rules, with the match reported at the exact original bytes and the trick's
name in `Match.Via`: letters separated by single spaces (`"i g n o r e  p r e v i o u s"`, `spaced`), digits and
symbols standing in for letters in words of four or more characters (`"1gn0re"`, `leet`), and ROT13 (`rot13`,
opt-in with `Config.DecodeROT13` because it adds a second pass over the text). Not handled: a spaced run with no
double-space between words (the words cannot be split), other substitutions, other ciphers, and text that mixes
languages inside one phrase.

### Optional second stage: `Config.Classifier`

The rules are exact patterns, so paraphrases score 0. `Config.Classifier` is a hook for a scorer you supply (a small
model, an API call, anything): `func(text string) (float64, error)` returning the probability that the text is an
injection. The engine ships no model and keeps its rules-only default.

```go
eng, _ := intentscope.New(intentscope.Config{
    Classifier: func(text string) (float64, error) { return myModel.Score(text) },
}, intentscope.BaselineRules())
res, _ := eng.ScanPrompt(prompt) // res.Classified, res.ClassifierScore; RiskScore combines both by noisy-OR
```

Return a *calibrated* probability. The score is combined with the rules by noisy-OR and compared with the 0.5
threshold, so a model that returns 0.99 for most inputs flags almost everything, and one that is overcautious
clears nothing. A naive-Bayes posterior is the classic case (near 0 or 1); fit Platt scaling on rows the model did not
train on, and shift the log-odds for the share of attacks you actually expect (most real traffic is benign). The forge
repo's `go run ./experiments/corpus -calibrate` is a worked example, including how little of the gain survives on a
source the model never saw.

Rules of the road: it runs in `ScanPrompt` and `SanitizeContext`, never in `ScanOutput`. In `ScanPrompt` it runs only
on prompts the rules did not already flag (so it costs nothing on obvious attacks). In `SanitizeContext` it scores
the text left after the rules' removals, so an attack the rules already cut is not counted twice; it scores the
whole chunk and cannot say where an instruction is, so in `ModeFilter` a chunk it flags comes back with
`HasInjection` set and nothing extra removed, and in `ModeBlock` it can block the chunk. It gets the normalized
text, can add risk but never lower it, and so cannot clear something the rules caught. An error, a panic or a score outside [0, 1] fails closed (unsafe, unless `FailOpen`), wrapped in
`ErrClassifier`. The engine does not time the call out; bound it yourself. The C API takes it as a callback (`ps_engine_new_with_classifier`) and Python as `Engine(classifier=fn)`. `Config` now holds a function, so it can no longer be compared with `==`.

## Limits

Paraphrases (apart from the few the optional `paraphrase-en` pack catches), languages without a pack, look-alike letters from alphabets other than Cyrillic (for example Greek),
Cyrillic words made only of look-alikes, and letters split by punctuation or by anything other than single spaces all get through the baseline rules, and detecting instructions that are only phrased as plain
statements in third-party text is not built. The site shows recorded examples. A low score is not proof
that an input is safe.

## Testing and performance

`make test` runs vet and the tests with the race detector. Beyond the unit tests:

- **Fuzzing** (`make fuzz`, `FUZZTIME=10m make fuzz` for longer): `FuzzScan` drives all three entry points with every
  built-in pack and checks that nothing panics, scores stay in [0, 1], match and removal offsets stay inside the input
  and in order, results are deterministic and a classifier never lowers risk. `FuzzNormalize`, `FuzzFindEncoded` and
  `FuzzEvasionVariants` do the same for the normalizer, the decoders and the spelling-trick views, and `FuzzPrefilter` compares results with and without the prefilter. The seed inputs run as
  ordinary tests; `TestPathologicalInputsStayFast` feeds 64 KiB inputs built to be quadratic through every entry point.
- **Rule lint** (`make lint`, or `go run ./experiments/rulelint` in the forge repo for private packs): `LintRules` flags
  empty-matching regexes, unbounded wildcards, very short literals, duplicate patterns, missing descriptions and
  near-zero weights; a test also checks that built-in packs never reuse each other's IDs.
- **Benchmarks** (`make bench`). One machine (Apple M-series, Go 1.27, single thread), indicative only, every built-in
  pack except `english-only` loaded. Speed depends far more on what the text says than on how long it is:

  | input | time per scan |
  |---|---|
  | short prompts (about 50 to 100 bytes, rows of public datasets) | about 10 to 110 µs |
  | long jailbreak-style prompts (about 2 KB) | about 4 ms |
  | 64 KiB of text using few of the words the rules look for | about 4 ms |
  | 64 KiB of text full of them | about 160 ms (0.4 MB/s) |

  Before a regex runs, the engine checks that the text holds at least one substring every match must contain, derived
  from the pattern (`prefilter.go`). A fuzz test (`FuzzPrefilter`) checks that this never changes a result. Where the
  words are present the regex has to run, so measure with your own traffic before choosing packs for a latency budget.
  Heavy normalization is the allocation hot spot: an 18 KB prompt full of full-width and zero-width characters
  allocates about 8 MB. A regex rule may also declare `"requires"` (lowercase ASCII fragments); it is used only when
  nothing can be derived from the pattern.

## Layout

```
*.go            the engine (package intentscope)
internal/       vendored golang.org/x/text norm + transform (BSD; see internal/norm/LICENSE)
capi/           C ABI (c-shared library, JSON envelopes), used by the Python package
python/         Python package (ctypes) and tests
rules/          embedded baseline pack and the optional english-only and lang-* packs
schema/         JSON Schema and an example rule set
docs/           SRS and the section 4 design proposal
```

## Develop

```
make test          # go vet + go test -race
make python-test   # builds the shared library and runs pytest
make wheel         # platform wheel in python/dist/
```

Latency target: median under 1 ms for 1,000 characters. On a 2 GHz dual-core Celeron with the six baseline
rules, a scan took about 0.6 ms for ASCII text and just under 1.0 ms for non-ASCII text
(`go test -bench .`), measured before the look-alike step and the seventh rule were added and not
measured again on that machine. Larger rule sets will cost more.

## Not finished

- Decoding limits (`MaxDecodeDepth`, `MaxExpansion`) are enforced; homoglyph folding covers Cyrillic letters inside words that also have Latin letters (rule `HMG-001` flags such a word); Greek and other scripts are not folded.
- No rule yet for instruction-like statements embedded in third-party text (FR-2.2 in the SRS).
- Python wheels are built and tested on Linux (x86_64 and ARM) and macOS (ARM and Intel). There is none for Windows or
  musl-based Linux such as Alpine.

## License

Apache License 2.0; see [`LICENSE`](LICENSE). The copies of `golang.org/x/text` packages under `internal/` keep their own
BSD-style license (`internal/norm/LICENSE`, `internal/transform/LICENSE`), and the Python wheel carries it as
`LICENSE-THIRD-PARTY` because the shared library includes that code and the Go runtime.

---

References: [Prompt Injection Defense](https://codeforlife.dev/the-ai-shield-1-prompt-injection-defense-design/) ([KO](https://codeforlife.dev/the-ai-shield-%ed%94%84%eb%a1%ac%ed%94%84%ed%8a%b8-%ec%9d%b8%ec%a0%9d%ec%85%98-%eb%b0%a9%ec%96%b4-%ec%84%a4%ea%b3%84/)) · [7 Attack Scenarios](https://codeforlife.dev/prompt-injections-7-scenarios/) ([KO](https://codeforlife.dev/%ed%83%88%ec%98%a5%ea%b3%bc-%ed%94%84%eb%a1%ac%ed%94%84%ed%8a%b8-%ec%a3%bc%ec%9e%85%ec%9d%98-%ec%a7%84%ed%99%94-ai-%ea%b0%80%eb%93%9c%eb%a0%88%ec%9d%bc%ec%9d%84-%eb%ac%b4%eb%a0%a5%ed%99%94%ed%95%98/)) · [codeforlife.dev](https://codeforlife.dev/)
