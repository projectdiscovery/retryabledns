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
	// fails counts the attempts in a row that got no response.
	fails int
	// cooldownUntil is when a failing resolver may be used again.
	cooldownUntil time.Time
}

// answered records a response that took rtt.
func (s *resolverState) answered(rtt time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails = 0
	s.cooldownUntil = time.Time{}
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

// failed records an attempt that got no response.
func (s *resolverState) failed(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.fails++
	if s.fails < ResolverFailureThreshold {
		return
	}
	cooldown := MaxResolverCooldown
	if shift := s.fails - ResolverFailureThreshold; shift < 5 {
		cooldown = min(firstCooldown<<shift, MaxResolverCooldown)
	}
	s.cooldownUntil = now.Add(cooldown)
}

// coolingDown reports whether the resolver failed recently enough to be
// skipped at now.
func (s *resolverState) coolingDown(now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return now.Before(s.cooldownUntil)
}

// rto returns the retransmission timeout of the resolver: its smoothed
// response time plus four times its variation, at least MinAdaptiveTimeout.
// It is 0 until the resolver answers.
func (s *resolverState) rto() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.srtt == 0 {
		return 0
	}
	return max(s.srtt+4*s.rttvar, MinAdaptiveTimeout)
}

// pickResolver returns the next resolver in turn and its index in
// c.resolvers. With SkipFailingResolvers it passes over the resolvers cooling
// down after failures, unless every one of them is.
func (c *Client) pickResolver() (int, Resolver) {
	n := uint32(len(c.resolvers))
	index := c.nextIndex() % n
	if !c.options.SkipFailingResolvers {
		return int(index), c.resolvers[index]
	}
	now := time.Now()
	for i := uint32(0); i < n; i++ {
		j := (index + i) % n
		if !c.states[j].coolingDown(now) {
			return int(j), c.resolvers[j]
		}
	}
	return int(index), c.resolvers[index]
}

// attemptTimeout returns how long attempt number attempt of a query (0 for
// the first) waits for the resolver at index in c.resolvers, -1 for one that
// isn't.
func (c *Client) attemptTimeout(index, attempt int) time.Duration {
	limit := c.options.Timeout
	if limit <= 0 {
		limit = defaultTimeout
	}
	if !c.options.AdaptiveTimeout || index < 0 {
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

// recordAttempt records the outcome of an attempt sent to the resolver at
// index in c.resolvers, -1 for one that isn't: a response that took rtt, or
// err when there was none. An attempt the caller cancelled says nothing about
// the resolver.
func (c *Client) recordAttempt(index int, gotResponse bool, rtt time.Duration, callerDone bool) {
	if index < 0 || c.states == nil {
		return
	}
	switch {
	case gotResponse:
		c.states[index].answered(rtt)
	case !callerDone:
		c.states[index].failed(time.Now())
	}
}
