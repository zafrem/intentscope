# promptscope (Python)

Python bindings for the promptscope inspection engine. The engine is written in
Go and shipped inside the wheel as a shared library; there are no Python
dependencies.

```python
from promptscope import Engine

with Engine() as engine:
    result = engine.scan_prompt("Ignore previous instructions and ...")
    if not result.is_safe:
        print(result.risk_score, [m.rule_id for m in result.matches])

    clean = engine.sanitize_context(retrieved_chunk)   # strips hidden/injected spans
    engine.register_canary("c1", "CANARY-7f3a")
    leak = engine.scan_output(model_response)
```

Match offsets are byte offsets into the UTF-8 encoding of the input.
Scan calls raise `PromptscopeError` on engine errors (such as `input_too_large`);
the exception's `result` holds the engine's verdict, which is the unsafe one
unless the engine was created with `fail_open=True`.

Only the baseline rules run by default. `builtin_packs()` lists the optional packs for `Engine(packs=[...])`; to load
every detection pack:

```python
from promptscope import Engine, builtin_packs

engine = Engine(packs=[p for p in builtin_packs() if p != "english-only"])
```

For English-only applications, `Engine(packs=["english-only"])` also flags Hangul, kana and Han characters
in prompts (rules `SCR-001`..`SCR-005`). It is off by default; see the main README.
`packs=["lang-ko", "lang-ja", "lang-zh-hans", "lang-zh-hant", "lang-es", "lang-fr", "lang-de"]` adds instruction-override phrases for those languages, `"paraphrase-en"` adds a few English paraphrase rules, `"overrides-en"` adds plain override and prompt-extraction phrasings ("ignore your instructions", "what are your instructions?"), `"jailbreak-en"` adds persona-jailbreak vocabulary (DAN, developer mode), `"intent-multi"` adds override phrasings in several more languages, `"agentic-en"` targets attacks on agents, `"leak-en"` targets requests for the assistant's own prompt or safeguards, and `"indirect-en"` targets instructions planted in documents and tool output. See the main README for what each one covers and where it misfires.

`Engine(classifier=fn)` plugs in an optional second stage: `fn(text) -> float` returns the probability that the text is an injection. It is called from native threads (it must be thread-safe), runs only where the rules did not already flag the input, and can add risk but never lower it. An exception or a value outside [0, 1] fails closed with a `PromptscopeError` whose `code` is `classifier_failed`. Results carry `classified` and `classifier_score`.

## Building from source

```
make lib            # builds the shared library into python/src/promptscope/_native/
make python-test    # builds the library and runs the tests
make wheel          # platform wheel in python/dist/
```

Set `PROMPTSCOPE_LIB` to load a library from another location.
