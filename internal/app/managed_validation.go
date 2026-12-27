package app

import "sync"

// managedValidationCacheSize bounds the memoized policy-compatibility checks:
// each entry is one short key string and a bool, so the cache stays tiny and
// never stores a compiled engine or interferes with live traffic.
const managedValidationCacheSize = 64

// managedValidationCache remembers which managed-signature option sets have
// already compiled against an immutable signature set (identified by id and
// content digest). A policy save validates the same configuration repeatedly
// (candidate simulation, canonical prior, live save); the compile result is
// deterministic for one set digest and engine key, so a hit has the same
// verdict as compiling again.
type managedValidationCache struct {
	mu    sync.Mutex
	valid map[string]bool
}

func newManagedValidationCache() *managedValidationCache {
	return &managedValidationCache{valid: map[string]bool{}}
}

func (c *managedValidationCache) has(key string) bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.valid[key]
}

func (c *managedValidationCache) add(key string) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.valid) >= managedValidationCacheSize {
		c.valid = map[string]bool{}
	}
	c.valid[key] = true
}

// validateManagedSignatures returns the same verdict as
// compileManagedSignatures for a policy's managed-signature options, reusing
// a memoized success for an identical set digest and engine key. Failures are
// never cached. A successful compile made here is short-lived: when no test
// seam supplies a shared runtime, it is closed before returning so Coraza
// releases this WAF's memoized-pattern ownership instead of keeping one
// owner entry per saved policy change forever.
func (a *App) validateManagedSignatures(set signatureSet, options managedSignatureOptions) error {
	if a.testValidationCache == nil {
		return a.validateManagedCompile(set, options)
	}
	validated, e := validateManagedOptions(set, options)
	if e != nil {
		return e
	}
	key := set.ID + "|" + set.Digest + "|" + managedEngineKey(validated)
	if a.testValidationCache.has(key) {
		return nil
	}
	if e = a.validateManagedCompile(set, options); e != nil {
		return e
	}
	a.testValidationCache.add(key)
	return nil
}

// validateManagedCompile compiles one engine family for validation and
// releases it when this replica owns the result. A test seam returns a
// process-wide shared runtime that other replicas still use, so it is not
// closed here.
func (a *App) validateManagedCompile(set signatureSet, options managedSignatureOptions) error {
	runtime, _, e := a.compileManagedEngine(set, options)
	if e != nil {
		return e
	}
	if a.testCompileEngine == nil {
		closeManagedRuntime(runtime)
	}
	return nil
}
