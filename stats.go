package retryabledns

import (
	"sync/atomic"
	"time"
)

// ResolverStats is a point-in-time snapshot of a single resolver's
// performance counters. Returned by Client.Stats. All fields are safe
// to read; the snapshot does not alias the live counters.
type ResolverStats struct {
	// Resolver is the resolver address/URL these counters refer to.
	Resolver string
	// Requests is the total number of attempts dispatched to this
	// resolver (counts every retry independently).
	Requests uint64
	// Successes is the number of attempts that returned a usable
	// response (no transport/protocol error). A non-success rcode
	// still counts as a success here; rcode handling is the caller's
	// concern.
	Successes uint64
	// Errors is the number of attempts that failed before yielding a
	// response (timeouts, dial failures, malformed replies, ...).
	Errors uint64
	// TotalDuration is the cumulative round-trip time of every
	// recorded attempt (both successes and errors).
	TotalDuration time.Duration
	// AverageDuration is TotalDuration / Requests, or zero if no
	// attempts have been recorded yet.
	AverageDuration time.Duration
	// LastLatency is the round-trip time of the most recent attempt.
	LastLatency time.Duration
	// LastError carries the error of the most recent failed attempt,
	// or nil if the last attempt succeeded (or there were none).
	LastError error
}

// resolverStats is the live, mutable counter set for a single resolver.
// All counters, including lastError, are updated lock-free.
type resolverStats struct {
	requests      atomic.Uint64
	successes     atomic.Uint64
	errors        atomic.Uint64
	totalDuration atomic.Int64 // nanoseconds
	lastLatency   atomic.Int64 // nanoseconds
	lastError     atomic.Pointer[error]
}

func (rs *resolverStats) record(duration time.Duration, err error) {
	rs.requests.Add(1)
	rs.totalDuration.Add(duration.Nanoseconds())
	rs.lastLatency.Store(duration.Nanoseconds())
	if err != nil {
		rs.errors.Add(1)
		rs.lastError.Store(&err)
		return
	}
	rs.successes.Add(1)
	if rs.lastError.Load() != nil {
		rs.lastError.Store(nil)
	}
}

func (rs *resolverStats) snapshot(resolver string) ResolverStats {
	reqs := rs.requests.Load()
	total := time.Duration(rs.totalDuration.Load())
	var avg time.Duration
	if reqs > 0 {
		avg = total / time.Duration(reqs)
	}
	var lastErr error
	if p := rs.lastError.Load(); p != nil {
		lastErr = *p
	}
	return ResolverStats{
		Resolver:        resolver,
		Requests:        reqs,
		Successes:       rs.successes.Load(),
		Errors:          rs.errors.Load(),
		TotalDuration:   total,
		AverageDuration: avg,
		LastLatency:     time.Duration(rs.lastLatency.Load()),
		LastError:       lastErr,
	}
}

// statsRegistry holds the live counters for the resolvers configured in the
// client. The map is built once at construction for the fixed set of
// configured resolvers and is never mutated afterwards, so record() is
// completely lock-free on the hot path. Ad-hoc nameservers (Trace referrals,
// QueryParallel targets, AXFR name servers, explicit per-call resolvers) are
// never recorded.
type statsRegistry struct {
	entries map[string]*resolverStats
}

func newStatsRegistry(resolvers ...string) *statsRegistry {
	entries := make(map[string]*resolverStats, len(resolvers))
	for _, r := range resolvers {
		if r != "" {
			if _, exists := entries[r]; !exists {
				entries[r] = &resolverStats{}
			}
		}
	}
	return &statsRegistry{entries: entries}
}

// record updates the counters for resolver with the duration and result
// of a single attempt. An empty or non-configured resolver is a no-op, so
// callers don't need to guard the "unknown resolver" path and ad-hoc
// nameservers can't grow the map.
func (r *statsRegistry) record(resolver string, duration time.Duration, err error) {
	rs, ok := r.entries[resolver]
	if !ok {
		return
	}
	rs.record(duration, err)
}

// snapshot returns the current counter values for every resolver that
// has been observed at least once. The returned map is fully owned by
// the caller.
func (r *statsRegistry) snapshot() map[string]ResolverStats {
	out := make(map[string]ResolverStats, len(r.entries))
	for resolver, rs := range r.entries {
		snap := rs.snapshot(resolver)
		if snap.Requests == 0 {
			continue
		}
		out[resolver] = snap
	}
	return out
}

// reset zeroes all counters. New attempts after a reset start from zero.
func (r *statsRegistry) reset() {
	for _, rs := range r.entries {
		rs.requests.Store(0)
		rs.successes.Store(0)
		rs.errors.Store(0)
		rs.totalDuration.Store(0)
		rs.lastLatency.Store(0)
		rs.lastError.Store(nil)
	}
}

// Stats returns a point-in-time snapshot of the per-resolver counters
// accumulated by every attempt the client has issued so far against its
// configured resolvers. Network resolvers are keyed by "proto:host:port"
// (for example "udp:1.1.1.1:53" or "tcp:1.1.1.1:53") and DoH resolvers by
// their URL. Only configured resolvers that have seen at least one attempt
// are included. Nameservers reached outside the configured list (Trace
// referrals, QueryParallel, AXFR, QueryMultipleWithResolver) are not tracked.
//
// Stats are tracked automatically; there is no opt-in. Counters are
// updated lock-free so they have negligible cost on the hot path.
func (c *Client) Stats() map[string]ResolverStats {
	return c.stats.snapshot()
}

// ResetStats drops all per-resolver counters. Future attempts start
// from zero. This is purely additive and does not affect resolution
// behavior.
func (c *Client) ResetStats() {
	c.stats.reset()
}

// recordStats is the single chokepoint through which resolver attempts
// publish their outcome to the stats registry.
func (c *Client) recordStats(resolver Resolver, start time.Time, err error) {
	if resolver == nil {
		return
	}
	c.stats.record(resolverKey(resolver), time.Since(start), err)
}

// resolverKey returns the stats key for a resolver: "proto:host:port" for
// network resolvers so distinct transports on the same host:port are tracked
// separately, and Resolver.String() for DoH resolvers.
func resolverKey(r Resolver) string {
	switch nr := r.(type) {
	case nil:
		return ""
	case *NetworkResolver:
		if nr == nil {
			return ""
		}
		return nr.Protocol.StringWithSemicolon() + nr.String()
	case NetworkResolver:
		return nr.Protocol.StringWithSemicolon() + nr.String()
	default:
		return r.String()
	}
}

// resolverKeys returns the stats keys of the configured resolvers.
func resolverKeys(resolvers []Resolver) []string {
	keys := make([]string, 0, len(resolvers))
	for _, r := range resolvers {
		if k := resolverKey(r); k != "" {
			keys = append(keys, k)
		}
	}
	return keys
}
