package retryabledns

import (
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
	// resolver answers again. level is the number of cooldowns since.
	failing bool
	level   int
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

// answered records a response that took rtt.
func (s *resolverState) answered(rtt time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails, s.backoff, s.level = 0, 0, 0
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
	if !s.failing && s.fails < ResolverFailureThreshold {
		return
	}
	// the threshold is reached, or the attempt after a cooldown failed too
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
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.srtt == 0 {
		return 0
	}
	return max(s.srtt+4*s.rttvar, MinAdaptiveTimeout) << s.backoff
}

// pickResolver returns the next resolver in turn and its index in
// c.resolvers, other than the one at avoid when there is another (-1 avoids
// none). With SkipFailingResolvers it passes over the resolvers cooling down
// after failures, unless every one of them is, and lets one attempt try a
// failing resolver once its cooldown is over.
func (c *Client) pickResolver(avoid int) (int, Resolver) {
	n := uint32(len(c.resolvers))
	index := c.nextIndex() % n
	if n > 1 && int(index) == avoid {
		index = (index + 1) % n
	}
	if !c.options.SkipFailingResolvers {
		return int(index), c.resolvers[index]
	}
	now := time.Now()
	for i := uint32(0); i < n; i++ {
		j := (index + i) % n
		if n > 1 && int(j) == avoid {
			continue
		}
		if c.states[j].usable(now) {
			return int(j), c.resolvers[j]
		}
	}
	return int(index), c.resolvers[index]
}

// needsConfirmation reports whether an answer without records from the
// resolver at index waits for another resolver to confirm it, with
// ConfirmNegative: when the client picks among several resolvers and none
// gave one before. denier is the resolver that gave one already, -1 if none.
func (c *Client) needsConfirmation(index, denier int) bool {
	return c.options.ConfirmNegative && index >= 0 && denier < 0 && len(c.resolvers) > 1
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
	timeout := c.states[index].rto()
	if timeout == 0 {
		return limit
	}
	for i := 0; i < attempt && timeout < limit; i++ {
		timeout *= 2
	}
	return min(timeout, limit)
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
		c.states[index].answered(now.Sub(started))
	case callerDone:
		c.states[index].released(started)
	default:
		c.states[index].failed(started, now)
	}
}
