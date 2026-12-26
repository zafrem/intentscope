// Command capi builds the C ABI of intentscope:
//
//	go build -buildmode=c-shared -o libintentscope.so ./capi
//
// Every function that returns a char* returns a JSON envelope the caller must
// release with ps_free:
//
//	{"ok":true,"result":{...}}
//	{"ok":false,"error":"<code>","message":"...","result":{...}}
//
// The result of a failed scan is the verdict the engine reports alongside the
// error (unsafe by default; safe with fail_open). Error codes: input_too_large,
// invalid_rules, no_rules, invalid_handle, invalid_argument, internal.
//
// ps_engine_new_with_classifier additionally takes a C callback that scores text for the engine's optional
// second stage (intentscope.Config.Classifier):
//
//	double classify(const char *text, size_t len, int *err);
//
// It returns the probability in [0, 1] that the text is an injection and sets *err non-zero on failure. It may be
// called from any thread, concurrently, and must stay valid until ps_engine_free. Failures fail closed (code
// classifier_failed).
//
// Text is passed as pointer and byte length, so it may contain NUL bytes.
// Engine handles are non-zero integers; 0 is never a valid handle.
package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef double (*ps_classifier_fn)(const char *text, size_t len, int *err);

// cgo cannot call a C function pointer directly.
static inline double ps_call_classifier(ps_classifier_fn f, const char *text, size_t len, int *err) {
	return f(text, len, err);
}
*/
import "C"

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"unsafe"

	"github.com/zafrem/intentscope"
)

// 2 added ps_engine_new_with_classifier and the classified/classifier_score result fields; 3 added ps_builtin_packs;
// 4 added ps_preprocess and config.normalize_output.
const abiVersion = 4

var (
	mu      sync.RWMutex
	engines = map[uint64]intentscope.Engine{}
	packs   = map[uint64][]string{} // built-in packs layered over the baseline, per engine
	next    uint64
)

type configJSON struct {
	PromptThreshold  float64  `json:"prompt_threshold"`
	ContextThreshold float64  `json:"context_threshold"`
	LeakThreshold    float64  `json:"leak_threshold"`
	SanitizeMode     string   `json:"sanitize_mode"` // "filter" (default) or "block"
	FailOpen         bool     `json:"fail_open"`
	DecodeROT13      bool     `json:"decode_rot13"`
	NormalizeOutput  bool     `json:"normalize_output"`
	Packs            []string `json:"packs"` // built-in packs on top of the baseline, e.g. "english-only"
	Limits           struct {
		MaxInputBytes   int `json:"max_input_bytes"`
		MaxDecodeDepth  int `json:"max_decode_depth"`
		MaxExpansion    int `json:"max_expansion"`
		MinEncodedBytes int `json:"min_encoded_bytes"`
	} `json:"limits"`
}

type envelope struct {
	OK      bool   `json:"ok"`
	Error   string `json:"error,omitempty"`
	Message string `json:"message,omitempty"`
	Result  any    `json:"result,omitempty"`
}

func reply(env envelope) *C.char {
	b, err := json.Marshal(env)
	if err != nil {
		b = []byte(`{"ok":false,"error":"internal","message":"encoding failed"}`)
	}
	return C.CString(string(b))
}

func ok(result any) *C.char { return reply(envelope{OK: true, Result: result}) }

func fail(code string, err error, result any) *C.char {
	msg := code
	if err != nil {
		msg = err.Error()
	}
	return reply(envelope{Error: code, Message: msg, Result: result})
}

func errCode(err error) string {
	switch {
	case errors.Is(err, intentscope.ErrInputTooLarge):
		return "input_too_large"
	case errors.Is(err, intentscope.ErrInvalidRules):
		return "invalid_rules"
	case errors.Is(err, intentscope.ErrNoRules):
		return "no_rules"
	case errors.Is(err, intentscope.ErrClassifier):
		return "classifier_failed"
	}
	return "internal"
}

// guard turns a panic into an internal-error envelope instead of crashing the host process.
func guard(out **C.char) {
	if r := recover(); r != nil {
		*out = fail("internal", fmt.Errorf("panic: %v", r), nil)
	}
}

func goString(p *C.char, n C.size_t) string {
	if p == nil || n == 0 {
		return ""
	}
	return C.GoStringN(p, C.int(n))
}

func lookup(h C.uint64_t) (intentscope.Engine, bool) { return get(uint64(h)) }

func get(h uint64) (intentscope.Engine, bool) {
	mu.RLock()
	defer mu.RUnlock()
	e, ok := engines[h]
	return e, ok
}

func drop(h uint64) {
	mu.Lock()
	delete(engines, h)
	delete(packs, h)
	mu.Unlock()
}

func decodeConfig(raw string) (configJSON, error) {
	var c configJSON
	if raw != "" {
		dec := json.NewDecoder(bytes.NewReader([]byte(raw)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&c); err != nil {
			return c, err
		}
	}
	return c, nil
}

// buildRules returns the baseline pack with the named built-in packs merged on top, in order.
func buildRules(names []string) (*intentscope.RuleSet, error) {
	sets := []*intentscope.RuleSet{intentscope.BaselineRules()}
	for _, n := range names {
		rs, err := intentscope.BuiltinPack(n)
		if err != nil {
			return nil, err
		}
		sets = append(sets, rs)
	}
	return intentscope.MergeRules(sets...)
}

func buildConfig(raw string) (intentscope.Config, error) {
	c, err := decodeConfig(raw)
	if err != nil {
		return intentscope.Config{}, err
	}
	cfg := intentscope.Config{
		PromptThreshold:  c.PromptThreshold,
		ContextThreshold: c.ContextThreshold,
		LeakThreshold:    c.LeakThreshold,
		FailOpen:         c.FailOpen,
		DecodeROT13:      c.DecodeROT13,
		NormalizeOutput:  c.NormalizeOutput,
		Limits: intentscope.Limits{
			MaxInputBytes:   c.Limits.MaxInputBytes,
			MaxDecodeDepth:  c.Limits.MaxDecodeDepth,
			MaxExpansion:    c.Limits.MaxExpansion,
			MinEncodedBytes: c.Limits.MinEncodedBytes,
		},
	}
	switch c.SanitizeMode {
	case "", "filter":
		cfg.SanitizeMode = intentscope.ModeFilter
	case "block":
		cfg.SanitizeMode = intentscope.ModeBlock
	default:
		return cfg, fmt.Errorf("unknown sanitize_mode %q", c.SanitizeMode)
	}
	return cfg, nil
}

//export ps_abi_version
func ps_abi_version() C.int { return abiVersion }

// ps_builtin_packs lists the pack names the "packs" config field accepts. The result is {"packs": [...]}.
//
//export ps_builtin_packs
func ps_builtin_packs() (out *C.char) {
	defer guard(&out)
	return ok(map[string][]string{"packs": intentscope.BuiltinPackNames})
}

// ps_engine_new creates an engine with the embedded baseline rules plus any built-in packs named in config.
// config is optional JSON (may be NULL). The result is {"handle": N}.
//
//export ps_engine_new
func ps_engine_new(config *C.char, configLen C.size_t) (out *C.char) {
	defer guard(&out)
	return newEngine(config, configLen, nil)
}

// ps_engine_new_with_classifier is ps_engine_new plus a second-stage classifier callback (see the package comment).
// A NULL callback is the same as ps_engine_new.
//
//export ps_engine_new_with_classifier
func ps_engine_new_with_classifier(config *C.char, configLen C.size_t, classifier unsafe.Pointer) (out *C.char) {
	defer guard(&out)
	if classifier == nil {
		return newEngine(config, configLen, nil)
	}
	return newEngine(config, configLen, wrapClassifier(C.ps_classifier_fn(classifier)))
}

// wrapClassifier adapts a C callback to intentscope.Classifier. The text is copied into C memory for the call, so
// the callback never sees Go memory and cannot keep a pointer into it.
func wrapClassifier(fn C.ps_classifier_fn) intentscope.Classifier {
	return func(text string) (float64, error) {
		cs := C.CString(text) // keeps embedded NULs; the length is passed separately
		defer C.free(unsafe.Pointer(cs))
		var cerr C.int
		p := float64(C.ps_call_classifier(fn, cs, C.size_t(len(text)), &cerr))
		if cerr != 0 {
			return 0, errors.New("classifier callback reported an error")
		}
		return p, nil
	}
}

func newEngine(config *C.char, configLen C.size_t, cls intentscope.Classifier) *C.char {
	raw := goString(config, configLen)
	cfg, err := buildConfig(raw)
	if err != nil {
		return fail("invalid_argument", err, nil)
	}
	cfg.Classifier = cls
	c, _ := decodeConfig(raw) // already validated by buildConfig
	rules, err := buildRules(c.Packs)
	if err != nil {
		return fail("invalid_argument", err, nil)
	}
	e, err := intentscope.New(cfg, rules)
	if err != nil {
		return fail(errCode(err), err, nil)
	}
	mu.Lock()
	next++
	h := next
	engines[h] = e
	packs[h] = c.Packs
	mu.Unlock()
	return ok(map[string]uint64{"handle": h})
}

// ps_engine_free releases an engine. Freeing an unknown handle is a no-op.
//
//export ps_engine_free
func ps_engine_free(h C.uint64_t) { drop(uint64(h)) }

// ps_load_rules parses a JSON rule set and installs it. With merge non-zero it
// is layered over the baseline pack and the engine's configured packs; otherwise it replaces all rules.
//
//export ps_load_rules
func ps_load_rules(h C.uint64_t, rules *C.char, rulesLen C.size_t, merge C.int) (out *C.char) {
	defer guard(&out)
	e, found := lookup(h)
	if !found {
		return fail("invalid_handle", nil, nil)
	}
	rs, err := intentscope.LoadRules(bytes.NewReader([]byte(goString(rules, rulesLen))))
	if err != nil {
		return fail(errCode(err), err, nil)
	}
	if merge != 0 {
		mu.RLock()
		base, err := buildRules(packs[uint64(h)])
		mu.RUnlock()
		if err != nil {
			return fail(errCode(err), err, nil)
		}
		if rs, err = intentscope.MergeRules(base, rs); err != nil {
			return fail(errCode(err), err, nil)
		}
	}
	if err := e.Reload(rs); err != nil {
		return fail(errCode(err), err, nil)
	}
	return ok(map[string]string{"version": e.RulesVersion()})
}

//export ps_rules_version
func ps_rules_version(h C.uint64_t) (out *C.char) {
	defer guard(&out)
	e, found := lookup(h)
	if !found {
		return fail("invalid_handle", nil, nil)
	}
	return ok(map[string]string{"version": e.RulesVersion()})
}

//export ps_register_prompt
func ps_register_prompt(h C.uint64_t, id *C.char, idLen C.size_t, prompt *C.char, promptLen C.size_t) (out *C.char) {
	defer guard(&out)
	e, found := lookup(h)
	if !found {
		return fail("invalid_handle", nil, nil)
	}
	if err := e.RegisterPrompt(goString(id, idLen), goString(prompt, promptLen)); err != nil {
		return fail("invalid_argument", errors.New("system prompt is too short to fingerprint"), nil)
	}
	return ok(nil)
}

//export ps_register_canary
func ps_register_canary(h C.uint64_t, id *C.char, idLen C.size_t, token *C.char, tokenLen C.size_t) (out *C.char) {
	defer guard(&out)
	e, found := lookup(h)
	if !found {
		return fail("invalid_handle", nil, nil)
	}
	if err := e.RegisterCanary(goString(id, idLen), goString(token, tokenLen)); err != nil {
		return fail("invalid_argument", errors.New("canary token is empty"), nil)
	}
	return ok(nil)
}

//export ps_preprocess
func ps_preprocess(h C.uint64_t, text *C.char, n C.size_t) (out *C.char) {
	defer guard(&out)
	e, found := lookup(h)
	if !found {
		return fail("invalid_handle", nil, nil)
	}
	res, err := e.Preprocess(goString(text, n))
	if err != nil {
		return fail(errCode(err), err, res)
	}
	return ok(res)
}

//export ps_scan_prompt
func ps_scan_prompt(h C.uint64_t, text *C.char, n C.size_t) (out *C.char) {
	defer guard(&out)
	e, found := lookup(h)
	if !found {
		return fail("invalid_handle", nil, nil)
	}
	res, err := e.ScanPrompt(goString(text, n))
	if err != nil {
		return fail(errCode(err), err, res)
	}
	return ok(res)
}

//export ps_sanitize_context
func ps_sanitize_context(h C.uint64_t, text *C.char, n C.size_t) (out *C.char) {
	defer guard(&out)
	e, found := lookup(h)
	if !found {
		return fail("invalid_handle", nil, nil)
	}
	res, err := e.SanitizeContext(goString(text, n))
	if err != nil {
		return fail(errCode(err), err, res)
	}
	return ok(res)
}

//export ps_scan_output
func ps_scan_output(h C.uint64_t, text *C.char, n C.size_t) (out *C.char) {
	defer guard(&out)
	e, found := lookup(h)
	if !found {
		return fail("invalid_handle", nil, nil)
	}
	res, err := e.ScanOutput(goString(text, n))
	if err != nil {
		return fail(errCode(err), err, res)
	}
	return ok(res)
}

// ps_free releases a string returned by any ps_* function.
//
//export ps_free
func ps_free(p *C.char) {
	if p != nil {
		C.free(unsafe.Pointer(p))
	}
}

func main() {}
