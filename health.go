package retryabledns

import (
	"math"
	"slices"
	"sync"
	"time"
)

const (
	// ResolverFailureThreshold is the number of failures in a row after which
	// SkipFailingResolvers skips a resolver.
	ResolverFailureThreshold = 3
	// MaxResolverCooldown is the longest a failing resolver is skipped for.
	MaxResolverCooldown = 30 * time.Second
	// MinAdaptiveTimeout is the shortest an attempt waits with
	// AdaptiveTimeout: recursion for a name a resolver hasn't cached can take
	// a few hundred milliseconds even when its cached answers take one.
	MinAdaptiveTimeout = 250 * time.Millisecond

	// defaultTimeout is what dns.Client waits when Timeout is 0.
	defaultTimeout = 2 * time.Second
	// firstCooldown is how long a resolver is skipped once it reaches
	// ResolverFailureThreshold.
	firstCooldown = time.Second
)

// resolverState is what a client learned about one of its resolvers from the
// attempts it sent there: how fast it answers and whether it is failing.
type resolverState struct {
	mu sync.Mutex
	// srtt and rttvar are the smoothed response time and its variation, as
	// in RFC 6298; srtt is 0 until the resolver answers.
	srtt, rttvar time.Duration
	// backoff doubles the retransmission timeout for each attempt that timed
	// out since the last response, as RFC 6298 (5.5) does, so a resolver
	// that became slower than its timeout is waited for long enough to be
	// measured again.
	backoff int
	// fails counts the attempts in a row that got no response.
	fails int
	// failing is set once fails reaches ResolverFailureThreshold, until the
	// resolver answers again. level is the number of cooldowns in a row,
	// each twice as long as the one before: an answer ends a cooldown but
	// keeps level, so a resolver that answers a little and drops the rest,
	// as a rate-limited one does, is skipped for longer each time.
	// recovered is when it last answered after a cooldown; once it has
	// stayed healthy for MaxResolverCooldown since, level starts over.
	failing   bool
	level     int
	recovered time.Time
	// cooldownUntil is when a failing resolver may be tried again, and since
	// is when its last cooldown began: attempts sent before it were in
	// flight when it began, so their failures are already accounted for.
	cooldownUntil, since time.Time
	// probeStart is when the one attempt that tries a failing resolver after
	// its cooldown was sent; zero when none is in flight.
	probeStart time.Time
}

// maxBackoff caps the doublings of the retransmission timeout; Timeout caps
// the timeout itself well before it.
const maxBackoff = 6

// answered records a response, at now, that took rtt.
func (s *resolverState) answered(rtt time.Duration, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failing {
		s.recovered = now
	}
	s.fails, s.backoff = 0, 0
	s.failing = false
	s.cooldownUntil, s.probeStart = time.Time{}, time.Time{}
	if s.srtt == 0 {
		s.srtt, s.rttvar = rtt, rtt/2
		return
	}
	diff := s.srtt - rtt
	if diff < 0 {
		diff = -diff
	}
	s.rttvar = (3*s.rttvar + diff) / 4
	s.srtt = (7*s.srtt + rtt) / 8
}

// failed records an attempt sent at started that got no response by now.
func (s *resolverState) failed(started, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if started.Before(s.since) {
		// in flight when the last cooldown began, whose failures it is part of
		return
	}
	s.backoff = min(s.backoff+1, maxBackoff)
	if !s.probeStart.IsZero() && !started.Before(s.probeStart) {
		s.probeStart = time.Time{}
	}
	s.fails++
	if s.failing && started.Before(s.cooldownUntil) {
		// sent during the cooldown because every resolver was cooling down,
		// so it is part of the failures that began the cooldown
		return
	}
	if !s.failing && s.fails < ResolverFailureThreshold {
		return
	}
	// the threshold is reached, or the attempt after a cooldown failed too
	if !s.failing && now.Sub(s.recovered) >= MaxResolverCooldown {
		// healthy for a while since the last cooldowns: start over
		s.level = 0
	}
	s.failing = true
	s.cooldownUntil = now.Add(min(firstCooldown<<min(s.level, 5), MaxResolverCooldown))
	s.since = now
	s.level++
}

// released records that the attempt sent at started ended without saying
// anything about the resolver, because its caller gave up on it.
func (s *resolverState) released(started time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.probeStart.IsZero() && !started.Before(s.probeStart) {
		s.probeStart = time.Time{}
	}
}

// usable reports whether an attempt may be sent to the resolver at now. A
// failing resolver is skipped during its cooldown; after it, one attempt is
// let through to try it while the others still skip it.
func (s *resolverState) usable(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.failing {
		return true
	}
	if now.Before(s.cooldownUntil) {
		return false
	}
	if !s.probeStart.IsZero() && now.Sub(s.probeStart) < MaxResolverCooldown {
		return false
	}
	s.probeStart = now
	return true
}

// rto returns the retransmission timeout of the resolver: its smoothed
// response time plus four times its variation, at least MinAdaptiveTimeout,
// doubled for each attempt that timed out since its last response. It is 0
// until the resolver answers.
func (s *resolverState) rto() time.Duration {
	return s.attemptRTO(0, math.MaxInt64)
}

// attemptRTO returns rto doubled once per attempt of a query before attempt
// number attempt, up to limit, counting the doublings rto already has for the
// attempts that timed out since the last response. It is 0 until the
// resolver answers.
func (s *resolverState) attemptRTO(attempt int, limit time.Duration) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.srtt == 0 {
		return 0
	}
	timeout := max(s.srtt+4*s.rttvar, MinAdaptiveTimeout) << s.backoff
	for i := s.backoff; i < attempt && timeout < limit; i++ {
		timeout *= 2
	}
	return min(timeout, limit)
}

// pickResolver returns the next resolver in turn and its index in
// c.resolvers, passing over those listed in except, as Resolver.String gives
// them; ok is false when every resolver is listed. With SkipFailingResolvers
// it also passes over the resolvers cooling down after failures, unless every
// one left is, and lets one attempt try a failing resolver once its cooldown
// is over.
func (c *Client) pickResolver(except []string) (index int, resolver Resolver, ok bool) {
	n := uint32(len(c.resolvers))
	start := c.nextIndex() % n
	if len(except) == 0 && !c.options.SkipFailingResolvers {
		return int(start), c.resolvers[start], true
	}
	now := time.Now()
	first := -1
	for i := uint32(0); i < n; i++ {
		j := (start + i) % n
		if len(except) > 0 && slices.Contains(except, c.resolvers[j].String()) {
			continue
		}
		if !c.options.SkipFailingResolvers || c.states[j].usable(now) {
			return int(j), c.resolvers[j], true
		}
		if first < 0 {
			first = int(j)
		}
	}
	if first < 0 {
		return -1, nil, false
	}
	return first, c.resolvers[first], true
}

// attemptTimeout returns how long attempt number attempt of a query (0 for
// the first) waits for the resolver at index in c.resolvers, -1 for one that
// isn't. Earlier attempts wait the resolver's retransmission timeout, doubled
// per attempt; the last one waits Timeout.
func (c *Client) attemptTimeout(index, attempt int) time.Duration {
	limit := c.options.Timeout
	if limit <= 0 {
		limit = defaultTimeout
	}
	if !c.options.AdaptiveTimeout || index < 0 || attempt >= c.options.MaxRetries-1 {
		// the last attempt of a query waits the whole Timeout, so a resolver
		// that became slower than its estimate still answers and is measured
		return limit
	}
	if timeout := c.states[index].attemptRTO(attempt, limit); timeout > 0 {
		return timeout
	}
	return limit
}

// recordAttempt records the outcome of an attempt sent at started to the
// resolver at index in c.resolvers, -1 for one that isn't: whether it got a
// response. An attempt the caller cancelled says nothing about the resolver.
func (c *Client) recordAttempt(index int, gotResponse bool, started time.Time, callerDone bool) {
	if index < 0 || c.states == nil {
		return
	}
	now := time.Now()
	switch {
	case gotResponse:
		c.states[index].answered(now.Sub(started), now)
	case callerDone:
		c.states[index].released(started)
	default:
		c.states[index].failed(started, now)
	}
}
