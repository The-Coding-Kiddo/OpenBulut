package main

import (
	"context"
	"sync"
	"time"
)

// Build is one in-flight or finished provisioning run.
//
// It keeps every Step the pipeline has emitted so far, so that a browser which
// connects late (or reloads the page) sees the whole history rather than only
// what happens from now on.
type Build struct {
	ID        string
	UserID    int64
	Order     Order
	CreatedAt time.Time

	mu       sync.Mutex
	steps    []Step
	done     bool
	watchers []chan Step
}

// snapshot returns the steps so far and whether the build has finished.
func (b *Build) snapshot() ([]Step, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	out := make([]Step, len(b.steps))
	copy(out, b.steps)
	return out, b.done
}

// watch registers a channel that receives every future Step. The returned
// function unregisters it and must be called when the watcher goes away,
// otherwise the build would block trying to send to a dead listener.
func (b *Build) watch() (<-chan Step, func()) {
	ch := make(chan Step, 32)

	b.mu.Lock()
	b.watchers = append(b.watchers, ch)
	b.mu.Unlock()

	return ch, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		for i, w := range b.watchers {
			if w == ch {
				b.watchers = append(b.watchers[:i], b.watchers[i+1:]...)
				close(ch)
				return
			}
		}
	}
}

// record appends a Step and fans it out to every watcher.
func (b *Build) record(s Step) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.steps = append(b.steps, s)
	for _, w := range b.watchers {
		// Non-blocking send: a slow browser must never stall provisioning.
		select {
		case w <- s:
		default:
		}
	}
}

// finish marks the build complete and closes every watcher.
func (b *Build) finish() {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.done = true
	for _, w := range b.watchers {
		close(w)
	}
	b.watchers = nil
}

// BuildRegistry holds builds by ID so that the progress page can find them.
//
// Like sessions, this is in-memory: a restart loses build history, though the
// resources themselves survive in OpenStack. Persisting builds would be the
// natural next feature.
type BuildRegistry struct {
	mu     sync.RWMutex
	builds map[string]*Build
}

// NewBuildRegistry returns an empty registry.
func NewBuildRegistry() *BuildRegistry {
	return &BuildRegistry{builds: make(map[string]*Build)}
}

// Start creates a build, launches the provisioner in its own goroutine and
// returns immediately so the HTTP handler can redirect the browser to the
// progress page while work continues in the background.
func (r *BuildRegistry) Start(p *Provisioner, user *User, order Order) (*Build, error) {
	id, err := randomID()
	if err != nil {
		return nil, err
	}

	b := &Build{
		ID:        id,
		UserID:    user.ID,
		Order:     order,
		CreatedAt: time.Now(),
	}

	r.mu.Lock()
	r.builds[id] = b
	r.mu.Unlock()

	go func() {
		// Deliberately not tied to the HTTP request's context: the build must
		// survive the customer closing the tab. A generous timeout stops a
		// wedged build from leaking a goroutine forever.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()

		steps := make(chan Step)
		go p.Run(ctx, user.OSProjectID, order, steps)

		for s := range steps {
			b.record(s)
		}
		b.finish()
	}()

	return b, nil
}

// Get returns a build by ID.
func (r *BuildRegistry) Get(id string) (*Build, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	b, ok := r.builds[id]
	return b, ok
}
