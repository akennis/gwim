// Copyright 2026 Albert Kennis. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alexbrainman/sspi"
	"github.com/patrickmn/go-cache"
)

// rigContext is a fake SSPI context, safe to use from many goroutines, whose
// next step is chosen by the client's token: "done" completes the handshake,
// "fail" fails it, anything else asks for another leg.
type rigContext struct {
	releases atomic.Int32
	rg       *rig
}

func (c *rigContext) Release() error { c.releases.Add(1); return nil }

// updating runs the rig's onUpdate, if a test set one, inside Update.
func (c *rigContext) updating(token string) {
	if c.rg.onUpdate != nil {
		c.rg.onUpdate(token)
	}
}

type rigKerberosContext struct{ *rigContext }

func (c rigKerberosContext) Update(token, _ []byte) (bool, []byte, error) {
	c.updating(string(token))
	switch string(token) {
	case "done":
		return true, []byte("mutual"), nil
	case "fail":
		return false, nil, errors.New("scripted failure")
	}
	return false, []byte("challenge"), nil
}
func (c rigKerberosContext) GetUsername() (string, error) { return "alice@CORP.EXAMPLE.COM", nil }
func (c rigKerberosContext) PackageName() (string, error) { return kerberosPackage, nil }

type rigNtlmContext struct{ *rigContext }

func (c rigNtlmContext) Update(token, _ []byte) (bool, []byte, error) {
	c.updating(string(token))
	switch string(token) {
	case "done":
		return true, nil, nil
	case "fail":
		return false, nil, errors.New("scripted failure")
	}
	return false, []byte(fakeNtlmChallenge), nil
}
func (c rigNtlmContext) GetUsername() (string, error) { return `CORP\alice`, nil }
func (c rigNtlmContext) PackageName() (string, error) { return ntlmPackage, nil }

// rig is one middleware wired to fake contexts, recording each context it
// starts and each OnAuthFailed error by connection.
type rig struct {
	sessions *cache.Cache
	h        http.Handler
	request  func(connID uint64, token string) *http.Request
	// onUpdate, if set before any request, runs inside every context's
	// Update with the client's token, so a test can hold requests there.
	onUpdate func(token string)

	mu       sync.Mutex
	ctxs     []*rigContext
	failures map[uint64]error
}

func (rg *rig) newContext() *rigContext {
	c := &rigContext{rg: rg}
	rg.mu.Lock()
	rg.ctxs = append(rg.ctxs, c)
	rg.mu.Unlock()
	return c
}

func (rg *rig) NewServerContext(*sspi.Credentials, uint32) serverContext {
	return rigKerberosContext{rg.newContext()}
}

type rigNtlmProvider struct{ *rig }

func (p rigNtlmProvider) NewServerContext(*sspi.Credentials, uint32) serverContext {
	return rigNtlmContext{p.newContext()}
}

func (rg *rig) handlers() AuthErrorHandlers {
	h := DefaultAuthErrorHandlers()
	inner := h.OnAuthFailed
	h.OnAuthFailed = func(w http.ResponseWriter, r *http.Request, err error) {
		id, _ := r.Context().Value(ContextKeyConnID).(uint64)
		rg.mu.Lock()
		rg.failures[id] = err
		rg.mu.Unlock()
		inner(w, r, err)
	}
	return h
}

func newRig(t *testing.T, kerberos bool, max int) *rig {
	t.Helper()
	return newRigWithCache(t, kerberos, max, cache.New(time.Hour, time.Hour))
}

// newRigWithCache is newRig keeping its handshakes in sessions.
func newRigWithCache(t *testing.T, kerberos bool, max int, sessions *cache.Cache) *rig {
	t.Helper()
	rg := &rig{sessions: sessions, failures: map[uint64]error{}}
	o := ServerAuthOptions{MaxPendingHandshakes: max}
	ok := http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})
	if kerberos {
		rg.h = negotiateAuthn(nil, rg, rg.sessions, KerberosOnly, rg.handlers(), o)(ok)
		rg.request = func(id uint64, token string) *http.Request { return negotiateRequest(token, id) }
	} else {
		rg.h = negotiateAuthn(nil, rigNtlmProvider{rg}, rg.sessions, KerberosOrNTLM, rg.handlers(), o)(ok)
		rg.request = func(id uint64, token string) *http.Request { return ntlmRequest(id, token) }
	}
	return rg
}

// leg is the outcome of one request.
type leg struct {
	status    int
	challenge bool  // a continuation token came back
	failed    error // what OnAuthFailed was given, if it ran
}

func (l leg) kept() bool {
	return l.status == http.StatusUnauthorized && l.challenge && l.failed == nil
}

// serve sends token on connection id, which closer (if not nil) tracks.
func (rg *rig) serve(id uint64, token string, closer *connCloser) leg {
	r := rg.request(id, token)
	if closer != nil {
		r = r.WithContext(context.WithValue(r.Context(), ContextKeyConnCloser, closer))
	}
	rr := httptest.NewRecorder()
	rg.h.ServeHTTP(rr, r)
	rg.mu.Lock()
	failed := rg.failures[id]
	delete(rg.failures, id)
	rg.mu.Unlock()
	www := rr.Header().Get(wwwAuthenticate)
	return leg{status: rr.Code, challenge: len(www) > 0 && www != negotiate && www != ntlmScheme, failed: failed}
}

func (rg *rig) ctx(i int) *rigContext {
	rg.mu.Lock()
	defer rg.mu.Unlock()
	return rg.ctxs[i]
}

var rigKinds = []struct {
	name     string
	kerberos bool
}{{"Kerberos", true}, {"NTLM", false}}

// Many new handshakes at once, each on its own connection, all past the
// point of asking for a second leg together: exactly MaxPendingHandshakes are
// kept, every other one is refused and its context released once. With the
// former check-then-insert the count overshoots here; run with -race.
func TestPendingHandshakes_ConcurrentLimitIsExact(t *testing.T) {
	const max, clients, rounds = 8, 256, 20
	for _, kind := range rigKinds {
		t.Run(kind.name, func(t *testing.T) {
			for round := 0; round < rounds; round++ {
				rg := newRig(t, kind.kerberos, max)
				start := make(chan struct{})
				legs := make([]leg, clients)
				var wg sync.WaitGroup
				for i := range legs {
					wg.Add(1)
					go func(i int) {
						defer wg.Done()
						<-start
						legs[i] = rg.serve(uint64(i+1), "first", nil)
					}(i)
				}
				close(start)
				wg.Wait()

				var kept, refused int
				for i, l := range legs {
					switch {
					case l.kept():
						kept++
					case errors.Is(l.failed, ErrTooManyHandshakes):
						refused++
					default:
						t.Fatalf("round %d, conn %d: unexpected outcome %+v", round, i+1, l)
					}
				}
				if kept != max || refused != clients-max {
					t.Fatalf("round %d: %d kept, %d refused; want exactly %d kept", round, kept, refused, max)
				}
				if n := rg.sessions.ItemCount(); n != max {
					t.Fatalf("round %d: %d handshakes in the cache, cap is %d", round, n, max)
				}
				var live, freed int
				for _, c := range rg.ctxs {
					switch c.releases.Load() {
					case 0:
						live++
					case 1:
						freed++
					default:
						t.Fatalf("round %d: a context was released %d times", round, c.releases.Load())
					}
				}
				if live != max || freed != clients-max {
					t.Fatalf("round %d: %d contexts live and %d released; want %d and %d", round, live, freed, max, clients-max)
				}
			}
		})
	}
}

// fakePending is a session for pendingHandshakes on its own; the eviction
// callback newPendingHandshakes installs releases it.
type fakePending struct {
	released atomic.Bool
	releases atomic.Int32
}

func (s *fakePending) ended() bool { return s.released.Load() }
func (s *fakePending) release() {
	s.releases.Add(1)
	s.released.Store(true)
}

// newFakePendingCache is a cache for fakePending sessions with no janitor: a
// test evicts by hand. newPendingHandshakes installs its eviction callback.
func newFakePendingCache(expiry time.Duration) *cache.Cache {
	return cache.New(expiry, 0)
}

// While handshakes are kept and dropped from many goroutines at once, the
// cache never holds more than the cap, and every handshake kept is released
// exactly once.
func TestPendingHandshakes_LimitHoldsUnderChurn(t *testing.T) {
	const max, workers, iterations = 4, 32, 300
	c := newFakePendingCache(time.Hour)
	p := newPendingHandshakes(c, ServerAuthOptions{MaxPendingHandshakes: max})
	r := httptest.NewRequest("GET", "/", nil)

	stop := make(chan struct{})
	var peak atomic.Int64
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			if n := int64(c.ItemCount()); n > peak.Load() {
				peak.Store(n)
			}
			select {
			case <-stop:
				return
			default:
			}
		}
	}()

	var wg sync.WaitGroup
	var kept atomic.Int32
	all := make([][]*fakePending, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			id := fmt.Sprintf("K%d", w+1)
			for i := 0; i < iterations; i++ {
				s := &fakePending{}
				all[w] = append(all[w], s)
				if err := p.keep(r, id, s); err != nil {
					if !errors.Is(err, ErrTooManyHandshakes) {
						t.Errorf("keep: %v", err)
					}
					continue
				}
				kept.Add(1)
				// Continue it once: this must not take another slot.
				if err := p.keep(r, id, s); err != nil {
					t.Errorf("continuing a kept handshake: %v", err)
				}
				c.Delete(id)
			}
		}(w)
	}
	wg.Wait()
	close(stop)
	<-watched

	if got := peak.Load(); got > max {
		t.Fatalf("the cache held %d handshakes at once, cap is %d", got, max)
	}
	if n := p.count(); n != 0 {
		t.Errorf("%d slots still taken with nothing kept", n)
	}
	if kept.Load() == 0 {
		t.Fatal("no handshake was ever kept")
	}
	var released int32
	for _, ss := range all {
		for _, s := range ss {
			if n := s.releases.Load(); n > 1 {
				t.Fatalf("a handshake was released %d times", n)
			}
			released += s.releases.Load()
		}
	}
	if released != kept.Load() {
		t.Errorf("%d handshakes kept but %d released", kept.Load(), released)
	}
}

// With a cap of one, the slot is given back when a handshake is refused,
// completes, fails, or its connection closes, and a handshake that continues
// keeps its slot rather than taking another. Each context is released once.
func TestPendingHandshakes_SlotLifecycle(t *testing.T) {
	for _, kind := range rigKinds {
		t.Run(kind.name, func(t *testing.T) {
			rg := newRig(t, kind.kerberos, 1)
			count := func(step string, want int) {
				t.Helper()
				if n := rg.sessions.ItemCount(); n != want {
					t.Fatalf("%s: %d handshakes kept, want %d", step, n, want)
				}
			}
			releases := func(step string, i int, want int32) {
				t.Helper()
				if n := rg.ctx(i).releases.Load(); n != want {
					t.Fatalf("%s: context %d released %d times, want %d", step, i, n, want)
				}
			}

			if l := rg.serve(1, "first", nil); !l.kept() {
				t.Fatalf("conn 1 first leg: %+v, want kept", l)
			}
			count("conn 1 kept", 1)

			// Rejection: no slot is taken, and the refused context is freed.
			if l := rg.serve(2, "first", nil); !errors.Is(l.failed, ErrTooManyHandshakes) || l.challenge {
				t.Fatalf("conn 2 over the cap: %+v, want ErrTooManyHandshakes", l)
			}
			count("conn 2 refused", 1)
			releases("conn 2 refused", 1, 1)

			// Continuation reuses the slot.
			if l := rg.serve(1, "again", nil); !l.kept() {
				t.Fatalf("conn 1 continuing: %+v, want kept", l)
			}
			count("conn 1 continued", 1)
			releases("conn 1 continued", 0, 0)

			// Completion frees the slot.
			if l := rg.serve(1, "done", nil); l.status != http.StatusOK {
				t.Fatalf("conn 1 completing: %+v, want 200", l)
			}
			count("conn 1 completed", 0)
			releases("conn 1 completed", 0, 1)

			// Connection close frees the slot.
			closer := &connCloser{}
			if l := rg.serve(3, "first", closer); !l.kept() {
				t.Fatalf("conn 3 after completion: %+v, want kept", l)
			}
			releases("conn 3 kept", 2, 0)
			closer.close()
			count("conn 3 closed", 0)
			releases("conn 3 closed", 2, 1)
			closer.close()
			releases("conn 3 closed twice", 2, 1)

			// Failure frees the slot.
			if l := rg.serve(4, "first", nil); !l.kept() {
				t.Fatalf("conn 4 after close: %+v, want kept", l)
			}
			if l := rg.serve(4, "fail", nil); l.failed == nil || errors.Is(l.failed, ErrTooManyHandshakes) {
				t.Fatalf("conn 4 failing: %+v, want the scripted failure", l)
			}
			count("conn 4 failed", 0)
			releases("conn 4 failed", 3, 1)

			if l := rg.serve(5, "first", nil); !l.kept() {
				t.Fatalf("conn 5 after failure: %+v, want kept", l)
			}
			count("conn 5 kept", 1)
		})
	}
}

// A handshake kept on a connection that has already closed is dropped at
// once, so it never holds a slot.
func TestPendingHandshakes_KeptAfterCloseIsDropped(t *testing.T) {
	c := newFakePendingCache(time.Hour)
	p := newPendingHandshakes(c, ServerAuthOptions{MaxPendingHandshakes: 1})
	closer := &connCloser{}
	closer.close()
	r := httptest.NewRequest("GET", "/", nil)
	r = r.WithContext(context.WithValue(r.Context(), ContextKeyConnCloser, closer))
	s := &fakePending{}
	if err := p.keep(r, "K1", s); err != nil {
		t.Fatal(err)
	}
	if c.ItemCount() != 0 || s.releases.Load() != 1 {
		t.Fatalf("%d kept, released %d times; want 0 kept, released once", c.ItemCount(), s.releases.Load())
	}
}

// An entry that has expired but not yet been evicted is released when a new
// handshake takes its key, not overwritten with its context leaked; with the
// cap reached, it is evicted to make room for a new handshake on another key
// rather than holding its slot until the janitor runs; and a handshake that
// itself expired before its next leg is refused.
func TestPendingHandshakes_Expiry(t *testing.T) {
	c := newFakePendingCache(time.Millisecond)
	p := newPendingHandshakes(c, ServerAuthOptions{MaxPendingHandshakes: 1})
	r := httptest.NewRequest("GET", "/", nil)

	old := &fakePending{}
	if err := p.keep(r, "K1", old); err != nil {
		t.Fatal(err)
	}
	time.Sleep(5 * time.Millisecond)
	// Same key: the expired one is evicted and released, the new one kept.
	fresh := &fakePending{}
	if err := p.keep(r, "K1", fresh); err != nil {
		t.Fatalf("a new handshake on the expired key: %v", err)
	}
	if old.releases.Load() != 1 || fresh.releases.Load() != 0 || c.ItemCount() != 1 {
		t.Fatalf("old released %d, fresh released %d, %d kept; want 1, 0, 1",
			old.releases.Load(), fresh.releases.Load(), c.ItemCount())
	}

	// Another key, cap reached: the expired entry makes way.
	time.Sleep(5 * time.Millisecond)
	other := &fakePending{}
	if err := p.keep(r, "K2", other); err != nil {
		t.Fatalf("a new key while an expired entry fills the cap: %v, want it kept", err)
	}
	if fresh.releases.Load() != 1 || p.count() != 1 || c.ItemCount() != 1 {
		t.Fatalf("expired entry released %d times, %d slots, %d kept; want 1, 1, 1",
			fresh.releases.Load(), p.count(), c.ItemCount())
	}

	// Continuing a handshake that expired: refused, released once, no slot.
	time.Sleep(5 * time.Millisecond)
	if err := p.keep(r, "K2", other); !errors.Is(err, errHandshakeDropped) {
		t.Fatalf("continuing an expired handshake: %v, want errHandshakeDropped", err)
	}
	if other.releases.Load() != 1 || c.ItemCount() != 0 || p.count() != 0 {
		t.Fatalf("expired handshake released %d times with %d kept; want once and 0", other.releases.Load(), c.ItemCount())
	}
}

// With the cap reached, a new handshake evicts the least recently kept one
// once that has waited staleAfter for its next leg, and is refused while
// every kept handshake is fresher.
func TestPendingHandshakes_EvictsStale(t *testing.T) {
	c := newFakePendingCache(time.Hour)
	p := newPendingHandshakes(c, ServerAuthOptions{MaxPendingHandshakes: 2})
	p.staleAfter = 20 * time.Millisecond
	r := httptest.NewRequest("GET", "/", nil)

	a, b := &fakePending{}, &fakePending{}
	if err := p.keep(r, "K1", a); err != nil {
		t.Fatal(err)
	}
	if err := p.keep(r, "K2", b); err != nil {
		t.Fatal(err)
	}
	if err := p.keep(r, "K3", &fakePending{}); !errors.Is(err, ErrTooManyHandshakes) {
		t.Fatalf("a new handshake with every slot fresh: %v, want ErrTooManyHandshakes", err)
	}
	time.Sleep(30 * time.Millisecond)
	// a goes on to its next leg, so b is now the least recently kept.
	if err := p.keep(r, "K1", a); err != nil {
		t.Fatalf("continuing a: %v", err)
	}
	if err := p.keep(r, "K3", &fakePending{}); err != nil {
		t.Fatalf("a new handshake with a stale one kept: %v, want it kept", err)
	}
	if b.releases.Load() != 1 || a.releases.Load() != 0 || p.count() != 2 || c.ItemCount() != 2 {
		t.Fatalf("b released %d, a released %d, %d slots, %d kept; want 1, 0, 2, 2",
			b.releases.Load(), a.releases.Load(), p.count(), c.ItemCount())
	}
}

// blockingPending is a session whose release waits for the test, so a test
// can look at the cap while an eviction is under way.
type blockingPending struct {
	fakePending
	entered, proceed chan struct{}
}

func (s *blockingPending) release() {
	close(s.entered)
	<-s.proceed
	s.fakePending.release()
}

// A slot is given back only once its context has been released: while an
// eviction is under way its slot still counts, and the session being evicted
// cannot be kept again.
func TestPendingHandshakes_SlotHeldUntilReleased(t *testing.T) {
	c := cache.New(time.Hour, 0)
	p := newPendingHandshakes(c, ServerAuthOptions{MaxPendingHandshakes: 1})
	r := httptest.NewRequest("GET", "/", nil)
	s := &blockingPending{entered: make(chan struct{}), proceed: make(chan struct{})}
	if err := p.keep(r, "K1", s); err != nil {
		t.Fatal(err)
	}
	evicted := make(chan struct{})
	go func() {
		defer close(evicted)
		c.Delete("K1") // as the janitor or a closing connection would
	}()
	<-s.entered
	if err := p.keep(r, "K2", &fakePending{}); !errors.Is(err, ErrTooManyHandshakes) {
		t.Errorf("a new handshake while the only slot's context is still live: %v, want ErrTooManyHandshakes", err)
	}
	if err := p.keep(r, "K1", s); !errors.Is(err, errHandshakeDropped) {
		t.Errorf("keeping a session that is being evicted: %v, want errHandshakeDropped", err)
	}
	close(s.proceed)
	<-evicted
	if n := p.count(); n != 0 || c.ItemCount() != 0 {
		t.Fatalf("%d slots, %d kept after the eviction; want 0 and 0", n, c.ItemCount())
	}
	if err := p.keep(r, "K2", &fakePending{}); err != nil {
		t.Errorf("the slot was not given back: %v", err)
	}
}

// A handshake evicted - its connection closed - while its leg was being
// processed is refused rather than put back, and takes no slot.
func TestPendingHandshakes_EvictedWhileContinuing(t *testing.T) {
	c := newFakePendingCache(time.Hour)
	p := newPendingHandshakes(c, ServerAuthOptions{MaxPendingHandshakes: 1})
	r := httptest.NewRequest("GET", "/", nil)
	s := &fakePending{}
	if err := p.keep(r, "K1", s); err != nil {
		t.Fatal(err)
	}
	c.Delete("K1") // the connection closes mid-leg
	if err := p.keep(r, "K1", s); !errors.Is(err, errHandshakeDropped) {
		t.Fatalf("keeping an evicted handshake: %v, want errHandshakeDropped", err)
	}
	if s.releases.Load() != 1 || c.ItemCount() != 0 {
		t.Fatalf("released %d times with %d kept; want once and 0", s.releases.Load(), c.ItemCount())
	}
	if err := p.keep(r, "K2", &fakePending{}); err != nil {
		t.Fatalf("the slot was not free afterwards: %v", err)
	}
}

func TestNewPendingHandshakes_DefaultCap(t *testing.T) {
	if p := newPendingHandshakes(cache.New(time.Minute, 0), ServerAuthOptions{}); p.max != DefaultMaxPendingHandshakes {
		t.Errorf("zero cap gives %d, want DefaultMaxPendingHandshakes", p.max)
	}
	if p := newPendingHandshakes(cache.New(time.Minute, 0), ServerAuthOptions{MaxPendingHandshakes: 3}); p.max != 3 {
		t.Errorf("cap 3 gives %d", p.max)
	}
}
