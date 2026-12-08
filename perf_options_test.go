package retryabledns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// blackhole is a UDP resolver that reads queries and never answers.
type blackhole struct {
	addr    string
	queries atomic.Int64
}

func newBlackhole(t *testing.T) *blackhole {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })
	bh := &blackhole{addr: conn.LocalAddr().String()}
	go func() {
		buf := make([]byte, 4096)
		for {
			if _, _, err := conn.ReadFrom(buf); err != nil {
				return
			}
			bh.queries.Add(1)
		}
	}()
	return bh
}

func newTestClient(t *testing.T, options Options) *Client {
	t.Helper()
	if options.MaxRetries == 0 {
		options.MaxRetries = 1
	}
	client, err := NewWithOptions(options)
	require.NoError(t, err)
	t.Cleanup(client.Close)
	return client
}

// TestStopOnNXDomainEndsQueryMultiple ensures NXDOMAIN ends a query of several
// types after one query, without ExitOnStatusCodes and with a list that
// doesn't name it.
func TestStopOnNXDomainEndsQueryMultiple(t *testing.T) {
	for name, exit := range map[string][]int{"legacy": nil, "success only": {dns.RcodeSuccess}} {
		t.Run(name, func(t *testing.T) {
			fr := newFakeResolver(t, dns.RcodeNameError)
			client := newTestClient(t, Options{
				BaseResolvers:     []string{fr.Addr()},
				MaxRetries:        5,
				ExitOnStatusCodes: exit,
				StopOnNXDomain:    true,
			})
			data, err := client.QueryMultiple(fakeHost, []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeMX})
			require.NoError(t, err)
			require.Equal(t, "NXDOMAIN", data.StatusCode)
			require.EqualValues(t, 1, fr.Queries())
		})
	}
}

// TestStopOnNXDomainDo ensures Do returns an NXDOMAIN reply without retrying.
func TestStopOnNXDomainDo(t *testing.T) {
	fr := newFakeResolver(t, dns.RcodeNameError)
	client := newTestClient(t, Options{BaseResolvers: []string{fr.Addr()}, MaxRetries: 5, StopOnNXDomain: true})
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(fakeHost), dns.TypeA)
	resp, err := client.Do(msg)
	require.NoError(t, err)
	require.Equal(t, dns.RcodeNameError, resp.Rcode)
	require.EqualValues(t, 1, fr.Queries())
}

// TestAttemptsUseNewIDs ensures every attempt of a query has its own ID, so a
// late reply to one attempt can't be read as the reply to another.
func TestAttemptsUseNewIDs(t *testing.T) {
	var mu sync.Mutex
	ids := map[uint16]struct{}{}
	fr := newFakeResolverFunc(t, func(req *dns.Msg) *dns.Msg {
		mu.Lock()
		ids[req.Id] = struct{}{}
		mu.Unlock()
		return fixedResponse(dns.RcodeServerFailure, nil)(req)
	})
	client := newTestClient(t, Options{BaseResolvers: []string{fr.Addr()}, MaxRetries: 4, ExitOnStatusCodes: []int{dns.RcodeSuccess}})
	_, _ = client.QueryMultiple(fakeHost, []uint16{dns.TypeA, dns.TypeAAAA})
	require.EqualValues(t, 8, fr.Queries())
	mu.Lock()
	defer mu.Unlock()
	require.Len(t, ids, 8)
}

func TestSkipRaw(t *testing.T) {
	fr := newFakeResolver(t, dns.RcodeSuccess, arecord(fakeHost, "203.0.113.10"))
	client := newTestClient(t, Options{BaseResolvers: []string{fr.Addr()}, SkipRaw: true})
	data, err := client.QueryMultiple(fakeHost, []uint16{dns.TypeA})
	require.NoError(t, err)
	require.Equal(t, []string{"203.0.113.10"}, data.A)
	require.Empty(t, data.Raw)
	require.NotNil(t, data.RawResp)
}

// delayedResolver answers A and AAAA queries after delay.
func delayedResolver(t *testing.T, delay time.Duration) *fakeResolver {
	t.Helper()
	answers := rrByQtype(map[uint16][]dns.RR{
		dns.TypeA:    {arecord(fakeHost, "203.0.113.10")},
		dns.TypeAAAA: {aaaarecord(fakeHost, "2001:db8::10")},
	})
	return newFakeResolverFunc(t, func(req *dns.Msg) *dns.Msg {
		time.Sleep(delay)
		return answers(req)
	})
}

// TestParallelResolveTakesOneRoundTrip ensures ParallelResolve asks for A and
// AAAA at the same time, and finds both.
func TestParallelResolveTakesOneRoundTrip(t *testing.T) {
	const delay = 150 * time.Millisecond
	for _, parallel := range []bool{false, true} {
		fr := delayedResolver(t, delay)
		client := newTestClient(t, Options{BaseResolvers: []string{fr.Addr()}, ParallelResolve: parallel, Timeout: 2 * time.Second})
		start := time.Now()
		data, err := client.Resolve(fakeHost)
		elapsed := time.Since(start)
		require.NoError(t, err)
		require.Equal(t, []string{"203.0.113.10"}, data.A)
		require.Equal(t, []string{"2001:db8::10"}, data.AAAA)
		if parallel {
			require.Less(t, elapsed, 2*delay-20*time.Millisecond)
		} else {
			require.GreaterOrEqual(t, elapsed, 2*delay)
		}
	}
}

// TestParallelResolveNXDomain ensures an NXDOMAIN answer settles the lookup.
func TestParallelResolveNXDomain(t *testing.T) {
	fr := newFakeResolver(t, dns.RcodeNameError)
	client := newTestClient(t, Options{
		BaseResolvers:     []string{fr.Addr()},
		MaxRetries:        3,
		ExitOnStatusCodes: []int{dns.RcodeSuccess, dns.RcodeNameError},
		ParallelResolve:   true,
		StopOnNXDomain:    true,
	})
	data, err := client.Resolve(fakeHost)
	require.NoError(t, err)
	require.Equal(t, "NXDOMAIN", data.StatusCode)
	require.LessOrEqual(t, fr.Queries(), int64(2))
}

// TestParallelResolveStatusOfRecords ensures a lookup that found records of
// one type reports the status of that answer, not the failure of the other.
func TestParallelResolveStatusOfRecords(t *testing.T) {
	fr := newFakeResolverFunc(t, func(req *dns.Msg) *dns.Msg {
		if req.Question[0].Qtype == dns.TypeA {
			return fixedResponse(dns.RcodeServerFailure, nil)(req)
		}
		return fixedResponse(dns.RcodeSuccess, []dns.RR{aaaarecord(fakeHost, "2001:db8::10")})(req)
	})
	client := newTestClient(t, Options{BaseResolvers: []string{fr.Addr()}, MaxRetries: 2, ParallelResolve: true})
	data, err := client.Resolve(fakeHost)
	require.NoError(t, err)
	require.Equal(t, []string{"2001:db8::10"}, data.AAAA)
	require.Equal(t, "NOERROR", data.StatusCode)
	require.Equal(t, dns.RcodeSuccess, data.StatusCodeRaw)
}

// TestMergeResolve covers how ParallelResolve merges the A and AAAA answers.
func TestMergeResolve(t *testing.T) {
	noerror := func(records ...string) *DNSData {
		d := &DNSData{StatusCode: "NOERROR", StatusCodeRaw: dns.RcodeSuccess}
		for _, r := range records {
			if net.ParseIP(r).To4() != nil {
				d.A = append(d.A, r)
			} else {
				d.AAAA = append(d.AAAA, r)
			}
		}
		return d
	}
	nxdomain := &DNSData{StatusCode: "NXDOMAIN", StatusCodeRaw: dns.RcodeNameError}
	servfail := &DNSData{StatusCode: "SERVFAIL", StatusCodeRaw: dns.RcodeServerFailure}
	failed := &DNSData{}
	errFailed := errors.Join(ErrRetriesExceeded, errors.New("i/o timeout"))

	tests := []struct {
		name       string
		a, aaaa    *DNSData
		aErr, xErr error
		status     string
		wantErr    bool
		addrs      int
	}{
		{name: "both found", a: noerror("192.0.2.1"), aaaa: noerror("2001:db8::1"), status: "NOERROR", addrs: 2},
		{name: "A found, AAAA failed", a: noerror("192.0.2.1"), aaaa: failed, xErr: errFailed, status: "NOERROR", addrs: 1},
		{name: "A failed, AAAA found", a: failed, aErr: errFailed, aaaa: noerror("2001:db8::1"), status: "NOERROR", addrs: 1},
		{name: "A SERVFAIL, AAAA found", a: servfail, aaaa: noerror("2001:db8::1"), status: "NOERROR", addrs: 1},
		{name: "A NXDOMAIN then failed, AAAA SERVFAIL", a: nxdomain, aErr: errFailed, aaaa: servfail, wantErr: true},
		{name: "A SERVFAIL, AAAA NXDOMAIN then failed", a: servfail, aaaa: nxdomain, xErr: errFailed, wantErr: true},
		{name: "A NXDOMAIN, AAAA cancelled", a: nxdomain, aaaa: failed, xErr: context.Canceled, status: "NXDOMAIN"},
		{name: "AAAA NXDOMAIN, A failed", a: failed, aErr: errFailed, aaaa: nxdomain, status: "NXDOMAIN"},
		{name: "both empty", a: noerror(), aaaa: noerror(), status: "NOERROR"},
		{name: "A empty, AAAA failed", a: noerror(), aaaa: failed, xErr: errFailed, wantErr: true},
		{name: "A empty, AAAA all SERVFAIL", a: noerror(), aaaa: failed, wantErr: true},
		{name: "both failed", a: failed, aErr: errFailed, aaaa: failed, xErr: errFailed, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			data, err := mergeResolve(tt.a, tt.aErr, tt.aaaa, tt.xErr)
			require.Equal(t, tt.status, data.StatusCode)
			require.Equal(t, tt.addrs, len(data.A)+len(data.AAAA))
			if tt.wantErr {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// TestQueryContextCancel ensures cancelling the context stops a query waiting
// on a resolver that doesn't answer.
func TestQueryContextCancel(t *testing.T) {
	for name, pool := range map[string]int{"unpooled": 0, "pooled": 4} {
		t.Run(name, func(t *testing.T) {
			bh := newBlackhole(t)
			client := newTestClient(t, Options{BaseResolvers: []string{bh.addr}, MaxRetries: 3, Timeout: 5 * time.Second, ConnectionPoolThreads: pool})
			ctx, cancel := context.WithCancel(context.Background())
			time.AfterFunc(50*time.Millisecond, cancel)
			start := time.Now()
			_, err := client.QueryMultipleContext(ctx, fakeHost, []uint16{dns.TypeA})
			require.ErrorIs(t, err, context.Canceled)
			require.Less(t, time.Since(start), time.Second)
			require.EqualValues(t, 1, bh.queries.Load())
		})
	}
}

// TestResolveContextDeadline ensures the deadline of the context bounds a
// parallel lookup.
func TestResolveContextDeadline(t *testing.T) {
	bh := newBlackhole(t)
	client := newTestClient(t, Options{BaseResolvers: []string{bh.addr}, MaxRetries: 3, Timeout: 5 * time.Second, ParallelResolve: true})
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	data, err := client.ResolveContext(ctx, fakeHost)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Empty(t, data.StatusCode)
	require.Less(t, time.Since(start), time.Second)
}

// TestAdaptiveTimeoutRecoversFromDrop ensures a dropped query costs the
// resolver's retransmission timeout, not Timeout.
func TestAdaptiveTimeoutRecoversFromDrop(t *testing.T) {
	var dropNext atomic.Bool
	fr := newFakeResolverFunc(t, func(req *dns.Msg) *dns.Msg {
		if dropNext.CompareAndSwap(true, false) {
			// the reply comes long after the client gave up on the attempt
			time.Sleep(3 * time.Second)
		}
		return fixedResponse(dns.RcodeSuccess, []dns.RR{arecord(fakeHost, "203.0.113.10")})(req)
	})
	for _, adaptive := range []bool{true, false} {
		client := newTestClient(t, Options{BaseResolvers: []string{fr.Addr()}, MaxRetries: 3, Timeout: 2 * time.Second, AdaptiveTimeout: adaptive})
		for i := 0; i < 5; i++ {
			_, err := client.QueryMultiple(fakeHost, []uint16{dns.TypeA})
			require.NoError(t, err)
		}
		dropNext.Store(true)
		start := time.Now()
		data, err := client.QueryMultiple(fakeHost, []uint16{dns.TypeA})
		elapsed := time.Since(start)
		require.NoError(t, err)
		require.Equal(t, []string{"203.0.113.10"}, data.A)
		if adaptive {
			require.Less(t, elapsed, MinAdaptiveTimeout+500*time.Millisecond)
		} else {
			require.GreaterOrEqual(t, elapsed, 2*time.Second)
		}
	}
}

func TestResolverStateRTO(t *testing.T) {
	var s resolverState
	require.Zero(t, s.rto())
	for i := 0; i < 10; i++ {
		s.answered(5*time.Millisecond, time.Now())
	}
	require.Equal(t, MinAdaptiveTimeout, s.rto())

	var slow resolverState
	for i := 0; i < 10; i++ {
		slow.answered(400*time.Millisecond, time.Now())
	}
	require.GreaterOrEqual(t, slow.rto(), 400*time.Millisecond)

	client := &Client{options: Options{Timeout: time.Second, MaxRetries: 3, AdaptiveTimeout: true}, states: []resolverState{{}}}
	require.Equal(t, time.Second, client.attemptTimeout(0, 0), "no sample yet")
	client.states[0].answered(5*time.Millisecond, time.Now())
	require.Equal(t, MinAdaptiveTimeout, client.attemptTimeout(0, 0))
	require.Equal(t, 2*MinAdaptiveTimeout, client.attemptTimeout(0, 1))
	require.Equal(t, time.Second, client.attemptTimeout(0, 2), "the last attempt waits Timeout")
	require.Equal(t, time.Second, client.attemptTimeout(-1, 0), "not one of the client's resolvers")

	single := &Client{options: Options{Timeout: time.Second, MaxRetries: 1, AdaptiveTimeout: true}, states: []resolverState{{}}}
	single.states[0].answered(5*time.Millisecond, time.Now())
	require.Equal(t, time.Second, single.attemptTimeout(0, 0), "a query's only attempt waits Timeout")
}

// TestResolverStateBackoff ensures a timeout doubles the retransmission
// timeout until the resolver answers again.
func TestResolverStateBackoff(t *testing.T) {
	var s resolverState
	s.answered(5*time.Millisecond, time.Now())
	now := time.Now()
	s.failed(now, now)
	require.Equal(t, 2*MinAdaptiveTimeout, s.rto())
	s.failed(now, now)
	require.Equal(t, 4*MinAdaptiveTimeout, s.rto())
	s.answered(5*time.Millisecond, time.Now())
	require.Equal(t, MinAdaptiveTimeout, s.rto())
}

// TestAttemptTimeoutDoublesOncePerRetry ensures each retry of a query waits
// twice as long as the attempt before, also when it goes to the resolver whose
// timeout the attempt before already doubled.
func TestAttemptTimeoutDoublesOncePerRetry(t *testing.T) {
	client := &Client{options: Options{Timeout: 10 * time.Second, MaxRetries: 4, AdaptiveTimeout: true}, states: []resolverState{{}}}
	client.states[0].answered(5*time.Millisecond, time.Now())
	require.Equal(t, MinAdaptiveTimeout, client.attemptTimeout(0, 0))
	now := time.Now()
	client.states[0].failed(now, now)
	require.Equal(t, 2*MinAdaptiveTimeout, client.attemptTimeout(0, 1))
	client.states[0].failed(now, now)
	require.Equal(t, 4*MinAdaptiveTimeout, client.attemptTimeout(0, 2))
	client.states[0].answered(5*time.Millisecond, time.Now())
	require.Equal(t, 4*MinAdaptiveTimeout, client.attemptTimeout(0, 2), "a resolver that didn't time out still waits longer per retry")
}

func TestResolverStateCooldown(t *testing.T) {
	var s resolverState
	now := time.Now()
	for i := 1; i < ResolverFailureThreshold; i++ {
		s.failed(now, now)
		require.True(t, s.usable(now))
	}
	s.failed(now, now)
	require.False(t, s.usable(now))

	t.Run("attempts in flight when the cooldown began don't extend it", func(t *testing.T) {
		for i := 0; i < 50; i++ {
			s.failed(now.Add(-time.Millisecond), now)
		}
		require.False(t, s.usable(now.Add(firstCooldown-time.Millisecond)))
	})

	later := now.Add(firstCooldown)
	require.True(t, s.usable(later), "one attempt tries it after the cooldown")
	require.False(t, s.usable(later), "the others keep skipping it while that one runs")

	s.failed(later, later)
	require.False(t, s.usable(later.Add(firstCooldown)), "the try failed: the next cooldown is twice as long")
	later = later.Add(2 * firstCooldown)
	require.True(t, s.usable(later))

	s.released(later)
	require.True(t, s.usable(later), "a cancelled try lets the next attempt try")

	s.answered(time.Millisecond, later)
	require.True(t, s.usable(later))
	require.True(t, s.usable(later), "answered: no longer failing")

	t.Run("a resolver that keeps failing after answering is skipped for longer", func(t *testing.T) {
		// it answered the try after its second cooldown, and fails again
		for i := 0; i < ResolverFailureThreshold; i++ {
			s.failed(later, later)
		}
		require.False(t, s.usable(later.Add(4*firstCooldown-time.Millisecond)), "the third cooldown in a row")
		later = later.Add(4 * firstCooldown)
		require.True(t, s.usable(later))
		s.answered(time.Millisecond, later)

		// healthy for MaxResolverCooldown: the next cooldown is the first
		later = later.Add(MaxResolverCooldown)
		for i := 0; i < ResolverFailureThreshold; i++ {
			s.failed(later, later)
		}
		require.False(t, s.usable(later.Add(firstCooldown-time.Millisecond)))
		later = later.Add(firstCooldown)
		require.True(t, s.usable(later), "starts over at the first cooldown")
		s.answered(time.Millisecond, later)
	})

	for i := 0; i < 20; i++ {
		s.failed(later, later)
		later = later.Add(MaxResolverCooldown)
		s.usable(later)
	}
	require.False(t, s.usable(later.Add(MaxResolverCooldown-time.Second)), "cooldowns stop growing at MaxResolverCooldown")
	require.True(t, s.usable(later.Add(MaxResolverCooldown)))
}

// TestResolverStateFallbackDuringCooldown ensures the attempts that reach a
// resolver during its cooldown, because every resolver is cooling down, don't
// extend it: the cooldowns grow once per cooldown, not once per attempt.
func TestResolverStateFallbackDuringCooldown(t *testing.T) {
	var s resolverState
	now := time.Now()
	for i := 0; i < ResolverFailureThreshold; i++ {
		s.failed(now, now)
	}
	require.False(t, s.usable(now))
	for i := 1; i <= 10; i++ {
		at := now.Add(time.Duration(i) * 10 * time.Millisecond)
		s.failed(at, at.Add(5*time.Millisecond))
	}
	later := now.Add(firstCooldown)
	require.True(t, s.usable(later), "tried again once the first cooldown is over")
	s.failed(later, later)
	require.False(t, s.usable(later.Add(2*firstCooldown-time.Millisecond)))
	require.True(t, s.usable(later.Add(2*firstCooldown)), "the try failed: the second cooldown")
}

// TestAdaptiveTimeoutFollowsSlowerResolver ensures a resolver that becomes
// slower than its measured timeout is still answered and measured again,
// rather than timing out on every query from then on.
func TestAdaptiveTimeoutFollowsSlowerResolver(t *testing.T) {
	for _, retries := range []int{1, 2} {
		var slow atomic.Bool
		fr := newFakeResolverFunc(t, func(req *dns.Msg) *dns.Msg {
			if slow.Load() {
				time.Sleep(600 * time.Millisecond)
			}
			return fixedResponse(dns.RcodeSuccess, []dns.RR{arecord(fakeHost, "203.0.113.10")})(req)
		})
		client := newTestClient(t, Options{BaseResolvers: []string{fr.Addr()}, MaxRetries: retries, Timeout: 2 * time.Second, AdaptiveTimeout: true})
		for i := 0; i < 10; i++ {
			_, err := client.QueryMultiple(fakeHost, []uint16{dns.TypeA})
			require.NoError(t, err)
		}
		slow.Store(true)
		for i := 0; i < 4; i++ {
			_, err := client.QueryMultiple(fakeHost, []uint16{dns.TypeA})
			require.NoError(t, err, "MaxRetries %d, query %d", retries, i)
		}
		require.GreaterOrEqual(t, client.states[0].rto(), 600*time.Millisecond)
	}
}

// TestDoLeavesMessageAlone ensures Do doesn't change the message it is given,
// so goroutines can send one message at once, and that the response carries
// its ID.
func TestDoLeavesMessageAlone(t *testing.T) {
	fr := newFakeResolver(t, dns.RcodeSuccess, arecord(fakeHost, "203.0.113.10"))
	client := newTestClient(t, Options{BaseResolvers: []string{fr.Addr()}, MaxRetries: 2, Timeout: time.Second})
	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(fakeHost), dns.TypeA)
	id := msg.Id
	var wg sync.WaitGroup
	errs := make([]error, 50)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, err := client.Do(msg)
			if err == nil && resp.Id != id {
				err = fmt.Errorf("response id %d, want %d", resp.Id, id)
			}
			errs[i] = err
		}()
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
	require.Equal(t, id, msg.Id)
}

// slowDeadlineConn delays SetWriteDeadline, which dns.Client calls before it
// writes: the window in which a cancel arrives after exchangeConn registered
// for it but before dns.Client set its own deadlines.
type slowDeadlineConn struct {
	*net.UDPConn
	once    sync.Once
	entered chan struct{}
}

func (c *slowDeadlineConn) SetWriteDeadline(t time.Time) error {
	c.once.Do(func() { close(c.entered) })
	time.Sleep(50 * time.Millisecond)
	return c.UDPConn.SetWriteDeadline(t)
}

// TestExchangeCancelBeforeDeadlines ensures a cancel that arrives before
// dns.Client sets its deadlines still ends the exchange.
func TestExchangeCancelBeforeDeadlines(t *testing.T) {
	raddr, err := net.ResolveUDPAddr("udp", newBlackhole(t).addr)
	require.NoError(t, err)
	udp, err := net.DialUDP("udp", nil, raddr)
	require.NoError(t, err)
	defer func() { _ = udp.Close() }()
	wrapped := &slowDeadlineConn{UDPConn: udp, entered: make(chan struct{})}

	msg := new(dns.Msg)
	msg.SetQuestion(dns.Fqdn(fakeHost), dns.TypeA)
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-wrapped.entered
		cancel()
	}()
	start := time.Now()
	_, reusable, err := exchangeConn(ctx, &dns.Client{Net: "udp", Timeout: 2 * time.Second}, msg, &dns.Conn{Conn: wrapped})
	require.ErrorIs(t, err, context.Canceled)
	require.False(t, reusable)
	require.Less(t, time.Since(start), 500*time.Millisecond)
}

// TestPoolWithLocalAddrPort ensures pooled queries don't compete for a fixed
// local port: pool sockets bind LocalAddrIP on ports of their own.
func TestPoolWithLocalAddrPort(t *testing.T) {
	fr := delayedResolver(t, 50*time.Millisecond)
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	port := l.LocalAddr().(*net.UDPAddr).Port
	require.NoError(t, l.Close())
	client := newTestClient(t, Options{
		BaseResolvers:         []string{fr.Addr()},
		Timeout:               time.Second,
		ConnectionPoolThreads: 4,
		LocalAddrIP:           net.ParseIP("127.0.0.1"),
		LocalAddrPort:         uint16(port),
	})
	var wg sync.WaitGroup
	errs := make([]error, 8)
	for i := range errs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, errs[i] = client.QueryMultiple(fakeHost, []uint16{dns.TypeA})
		}()
	}
	wg.Wait()
	for _, err := range errs {
		require.NoError(t, err)
	}
}

// TestParallelResolveWithLocalAddrPort ensures the A and AAAA queries of a
// parallel lookup don't compete for a fixed local port: without a pool they
// run one after the other, with one they still run at the same time.
func TestParallelResolveWithLocalAddrPort(t *testing.T) {
	const delay = 100 * time.Millisecond
	for name, pool := range map[string]int{"unpooled": 0, "pooled": 4} {
		t.Run(name, func(t *testing.T) {
			fr := delayedResolver(t, delay)
			l, err := net.ListenPacket("udp", "127.0.0.1:0")
			require.NoError(t, err)
			port := l.LocalAddr().(*net.UDPAddr).Port
			require.NoError(t, l.Close())
			client := newTestClient(t, Options{
				BaseResolvers:         []string{fr.Addr()},
				Timeout:               time.Second,
				ParallelResolve:       true,
				ConnectionPoolThreads: pool,
				LocalAddrIP:           net.ParseIP("127.0.0.1"),
				LocalAddrPort:         uint16(port),
			})
			for i := 0; i < 3; i++ {
				start := time.Now()
				data, err := client.Resolve(fakeHost)
				elapsed := time.Since(start)
				require.NoError(t, err)
				require.Equal(t, []string{"203.0.113.10"}, data.A, "lookup %d", i)
				require.Equal(t, []string{"2001:db8::10"}, data.AAAA, "lookup %d", i)
				if pool > 1 {
					require.Less(t, elapsed, 2*delay-20*time.Millisecond)
				}
			}
		})
	}
}

// TestSkipFailingResolvers ensures a resolver that stops answering gets no
// more queries once it failed ResolverFailureThreshold times in a row, while
// one that answers with an error rcode is never skipped.
func TestSkipFailingResolvers(t *testing.T) {
	bh := newBlackhole(t)
	servfail := newFakeResolver(t, dns.RcodeServerFailure)
	good := newFakeResolver(t, dns.RcodeSuccess, arecord(fakeHost, "203.0.113.10"))
	client := newTestClient(t, Options{
		BaseResolvers:        []string{bh.addr, servfail.Addr(), good.Addr()},
		MaxRetries:           3,
		Timeout:              100 * time.Millisecond,
		ExitOnStatusCodes:    []int{dns.RcodeSuccess, dns.RcodeNameError},
		SkipFailingResolvers: true,
	})
	for i := 0; i < 20; i++ {
		data, err := client.QueryMultiple(fakeHost, []uint16{dns.TypeA})
		require.NoError(t, err)
		require.Equal(t, []string{"203.0.113.10"}, data.A)
	}
	// one more if the test outlasts the first cooldown, which ends with a probe
	require.GreaterOrEqual(t, bh.queries.Load(), int64(ResolverFailureThreshold))
	require.LessOrEqual(t, bh.queries.Load(), int64(ResolverFailureThreshold+1))
	require.Greater(t, servfail.Queries(), int64(ResolverFailureThreshold))
}

// TestSkipFailingResolversUsesAllWhenAllFail ensures a client whose resolvers
// all fail keeps trying them.
func TestSkipFailingResolversUsesAllWhenAllFail(t *testing.T) {
	bh := newBlackhole(t)
	client := newTestClient(t, Options{BaseResolvers: []string{bh.addr}, MaxRetries: 1, Timeout: 20 * time.Millisecond, SkipFailingResolvers: true})
	for i := 0; i < 2*ResolverFailureThreshold; i++ {
		_, err := client.QueryMultiple(fakeHost, []uint16{dns.TypeA})
		require.Error(t, err)
	}
	require.EqualValues(t, 2*ResolverFailureThreshold, bh.queries.Load())
}

// TestPoolDoesNotLimitClientQueries ensures queries through a client with a
// pool run at the same time, beyond the size of the pool.
func TestPoolDoesNotLimitClientQueries(t *testing.T) {
	const delay = 100 * time.Millisecond
	fr := delayedResolver(t, delay)
	client := newTestClient(t, Options{BaseResolvers: []string{fr.Addr()}, ConnectionPoolThreads: 2, Timeout: 2 * time.Second})
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := client.QueryMultiple(fakeHost, []uint16{dns.TypeA})
			require.NoError(t, err)
		}()
	}
	wg.Wait()
	require.Less(t, time.Since(start), 5*delay)
}

func benchmarkQuery(b *testing.B, options Options) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		b.Fatal(err)
	}
	ready := make(chan struct{})
	server := &dns.Server{PacketConn: conn, NotifyStartedFunc: func() { close(ready) }, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		_ = w.WriteMsg(fixedResponse(dns.RcodeSuccess, []dns.RR{arecord(fakeHost, "203.0.113.10")})(r))
	})}
	go func() { _ = server.ActivateAndServe() }()
	<-ready
	defer func() { _ = server.Shutdown() }()
	options.BaseResolvers = []string{conn.LocalAddr().String()}
	options.MaxRetries = 1
	options.Timeout = 2 * time.Second
	client, err := NewWithOptions(options)
	if err != nil {
		b.Fatal(err)
	}
	defer client.Close()
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := client.QueryMultiple(fakeHost, []uint16{dns.TypeA}); err != nil {
				b.Error(err)
			}
		}
	})
}

func BenchmarkQuery(b *testing.B) {
	b.Run("default", func(b *testing.B) { benchmarkQuery(b, Options{}) })
	b.Run("skipraw", func(b *testing.B) { benchmarkQuery(b, Options{SkipRaw: true}) })
	b.Run("pool", func(b *testing.B) { benchmarkQuery(b, Options{ConnectionPoolThreads: 16}) })
	b.Run("pool+skipraw", func(b *testing.B) { benchmarkQuery(b, Options{ConnectionPoolThreads: 16, SkipRaw: true}) })
}

// TestQueryMultipleExcept ensures a query that excepts resolvers never asks
// them, so a caller can get a second opinion on an answer it doubts.
func TestQueryMultipleExcept(t *testing.T) {
	found := fixedResponse(dns.RcodeSuccess, []dns.RR{arecord(fakeHost, "203.0.113.10")})
	var liarQueries atomic.Int32
	liar := newFakeResolverFunc(t, func(req *dns.Msg) *dns.Msg {
		liarQueries.Add(1)
		return fixedResponse(dns.RcodeNameError, nil)(req)
	})
	good1, good2 := newFakeResolverFunc(t, found), newFakeResolverFunc(t, found)
	for _, skip := range []bool{false, true} {
		client := newTestClient(t, Options{
			BaseResolvers:        []string{liar.Addr(), good1.Addr(), good2.Addr()},
			MaxRetries:           2,
			Timeout:              time.Second,
			ExitOnStatusCodes:    []int{dns.RcodeSuccess, dns.RcodeNameError},
			StopOnNXDomain:       true,
			SkipFailingResolvers: skip,
		})
		liarQueries.Store(0)
		for i := 0; i < 20; i++ {
			data, err := client.QueryMultipleExceptContext(context.Background(), fakeHost, []uint16{dns.TypeA}, []string{liar.Addr()})
			require.NoError(t, err)
			require.Equal(t, []string{"203.0.113.10"}, data.A, "query %d", i)
			require.NotContains(t, data.Resolver, liar.Addr())
		}
		require.Zero(t, liarQueries.Load(), "the excepted resolver was asked")

		_, err := client.QueryMultipleExceptContext(context.Background(), fakeHost, []uint16{dns.TypeA}, []string{liar.Addr(), good1.Addr(), good2.Addr()})
		require.ErrorIs(t, err, ErrNoResolverLeft)

		// without exceptions it is QueryMultiple: the liar is asked too
		var nx int
		for i := 0; i < 6; i++ {
			data, err := client.QueryMultipleExceptContext(context.Background(), fakeHost, []uint16{dns.TypeA}, nil)
			require.NoError(t, err)
			if data.StatusCodeRaw == dns.RcodeNameError {
				nx++
			}
		}
		require.Equal(t, 2, nx, "skip=%v", skip)
	}
}
