package retryabledns

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

const connPoolTestTimeout = time.Second

type connPoolExchangeResult struct {
	response *dns.Msg
	err      error
}

func testConnPool(t *testing.T, resolver *fakeResolver) *ConnPool {
	t.Helper()
	host, port, err := net.SplitHostPort(resolver.Addr())
	require.NoError(t, err)
	pool, err := NewConnPool(NetworkResolver{Protocol: UDP, Host: host, Port: port}, 1)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func exchangeWithPool(pool *ConnPool, ctx context.Context) <-chan connPoolExchangeResult {
	result := make(chan connPoolExchangeResult, 1)
	go func() {
		msg := new(dns.Msg)
		msg.SetQuestion(dns.Fqdn(fakeHost), dns.TypeA)
		client := &dns.Client{Net: "udp", Timeout: 5 * time.Second}
		response, _, err := pool.Exchange(ctx, client, msg)
		result <- connPoolExchangeResult{response: response, err: err}
	}()
	return result
}

func awaitPoolExchange(t *testing.T, result <-chan connPoolExchangeResult) connPoolExchangeResult {
	t.Helper()
	select {
	case exchange := <-result:
		return exchange
	case <-time.After(connPoolTestTimeout):
		t.Fatal("pool exchange did not return")
		return connPoolExchangeResult{}
	}
}

func TestConnPoolExchange(t *testing.T) {
	resolver := newFakeResolver(t, dns.RcodeSuccess, arecord(fakeHost, "203.0.113.10"))
	pool := testConnPool(t, resolver)

	for i := 0; i < 2; i++ {
		result := awaitPoolExchange(t, exchangeWithPool(pool, context.Background()))
		require.NoError(t, result.err)
		require.Len(t, result.response.Answer, 1)
		require.Equal(t, "203.0.113.10", result.response.Answer[0].(*dns.A).A.String())
	}
}

func TestConnPoolExchangeAfterClose(t *testing.T) {
	resolver := newFakeResolver(t, dns.RcodeSuccess)
	pool := testConnPool(t, resolver)
	pool.Close()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	result := awaitPoolExchange(t, exchangeWithPool(pool, ctx))
	require.ErrorIs(t, result.err, context.Canceled)
	require.Nil(t, result.response)
	require.Zero(t, resolver.Queries())
}

func TestConnPoolCloseDuringExchange(t *testing.T) {
	queryReceived := make(chan struct{})
	releaseResponse := make(chan struct{})
	resolver := newFakeResolverFunc(t, func(msg *dns.Msg) *dns.Msg {
		close(queryReceived)
		<-releaseResponse
		return fixedResponse(dns.RcodeSuccess, nil)(msg)
	})
	t.Cleanup(func() { close(releaseResponse) })
	pool := testConnPool(t, resolver)
	result := exchangeWithPool(pool, context.Background())

	select {
	case <-queryReceived:
	case <-time.After(connPoolTestTimeout):
		t.Fatal("resolver did not receive the pool exchange")
	}
	pool.Close()

	require.Error(t, awaitPoolExchange(t, result).err)
}

// blockingResolver starts a resolver that holds the first query until the
// returned release is called and answers the others right away.
func blockingResolver(t *testing.T) (resolver *fakeResolver, firstReceived <-chan struct{}, release func()) {
	t.Helper()
	received := make(chan struct{})
	held := make(chan struct{})
	var count atomicCounter
	var releaseOnce sync.Once
	release = func() { releaseOnce.Do(func() { close(held) }) }
	resolver = newFakeResolverFunc(t, func(msg *dns.Msg) *dns.Msg {
		if count.next() == 1 {
			close(received)
			<-held
		}
		return fixedResponse(dns.RcodeSuccess, []dns.RR{arecord(fakeHost, "203.0.113.10")})(msg)
	})
	t.Cleanup(release)
	return resolver, received, release
}

// TestConnPoolDoesNotLimitQueriesInFlight ensures a query doesn't wait for a
// socket of the pool: with every socket busy it opens its own.
func TestConnPoolDoesNotLimitQueriesInFlight(t *testing.T) {
	resolver, firstReceived, release := blockingResolver(t)
	pool := testConnPool(t, resolver)
	first := exchangeWithPool(pool, context.Background())
	select {
	case <-firstReceived:
	case <-time.After(connPoolTestTimeout):
		t.Fatal("resolver did not receive the first exchange")
	}

	second := awaitPoolExchange(t, exchangeWithPool(pool, context.Background()))
	require.NoError(t, second.err)
	require.Len(t, second.response.Answer, 1)

	release()
	require.NoError(t, awaitPoolExchange(t, first).err)
	require.EqualValues(t, 2, resolver.Queries())
	// a pool of one keeps one idle socket
	require.Len(t, pool.LocalAddrs(), 1)
}

// TestConnPoolReusesSockets ensures consecutive queries go out on one socket.
func TestConnPoolReusesSockets(t *testing.T) {
	resolver := newFakeResolver(t, dns.RcodeSuccess, arecord(fakeHost, "203.0.113.10"))
	pool := testConnPool(t, resolver)
	for i := 0; i < 5; i++ {
		require.NoError(t, awaitPoolExchange(t, exchangeWithPool(pool, context.Background())).err)
	}
	remotes := resolver.Remotes()
	require.Len(t, remotes, 5)
	for _, remote := range remotes {
		require.Equal(t, remotes[0].String(), remote.String())
	}
}

// TestConnPoolExchangeDeadline ensures the deadline of the context bounds an
// exchange, and that its socket, which a late reply may still reach, isn't
// reused.
func TestConnPoolExchangeDeadline(t *testing.T) {
	resolver, _, _ := blockingResolver(t)
	pool := testConnPool(t, resolver)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	t.Cleanup(cancel)
	result := awaitPoolExchange(t, exchangeWithPool(pool, ctx))
	require.ErrorIs(t, result.err, context.DeadlineExceeded)
	require.Empty(t, pool.LocalAddrs())
}

// TestConnPoolExchangeCancel ensures cancelling the context, which sets no
// deadline, interrupts an exchange waiting for its reply.
func TestConnPoolExchangeCancel(t *testing.T) {
	resolver, firstReceived, _ := blockingResolver(t)
	pool := testConnPool(t, resolver)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	result := exchangeWithPool(pool, ctx)
	<-firstReceived
	cancel()
	require.ErrorIs(t, awaitPoolExchange(t, result).err, context.Canceled)
	require.Empty(t, pool.LocalAddrs())
}

// TestConnPoolCloseInterruptsExchanges ensures Close fails the exchanges in
// flight and the ones after it, which send nothing.
func TestConnPoolCloseInterruptsExchanges(t *testing.T) {
	resolver, firstReceived, _ := blockingResolver(t)
	pool := testConnPool(t, resolver)
	active := exchangeWithPool(pool, context.Background())
	<-firstReceived

	pool.Close()
	require.Error(t, awaitPoolExchange(t, active).err)
	require.ErrorIs(t, awaitPoolExchange(t, exchangeWithPool(pool, context.Background())).err, context.Canceled)
	require.EqualValues(t, 1, resolver.Queries())
}

// TestConnPoolKeepsAtMostSizeIdle ensures a burst of queries leaves no more
// idle sockets than the size of the pool.
func TestConnPoolKeepsAtMostSizeIdle(t *testing.T) {
	resolver := newFakeResolverFunc(t, func(msg *dns.Msg) *dns.Msg {
		time.Sleep(20 * time.Millisecond)
		return fixedResponse(dns.RcodeSuccess, nil)(msg)
	})
	host, port, err := net.SplitHostPort(resolver.Addr())
	require.NoError(t, err)
	pool, err := NewConnPool(NetworkResolver{Protocol: UDP, Host: host, Port: port}, 2)
	require.NoError(t, err)
	t.Cleanup(pool.Close)

	results := make([]<-chan connPoolExchangeResult, 10)
	for i := range results {
		results[i] = exchangeWithPool(pool, context.Background())
	}
	for _, result := range results {
		require.NoError(t, awaitPoolExchange(t, result).err)
	}
	require.Len(t, pool.LocalAddrs(), 2)
}

func TestConnPoolRepeatedClose(t *testing.T) {
	resolver := newFakeResolver(t, dns.RcodeSuccess)
	pool := testConnPool(t, resolver)

	closed := make(chan struct{})
	go func() {
		pool.Close()
		pool.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(connPoolTestTimeout):
		t.Fatal("repeated pool close did not return")
	}
}

// TestNewWithOptionsPoolsOnlyUDPResolvers ensures NewWithOptions builds
// connection pools only for UDP resolvers, the only ones whose queries use
// them. It used to dial a DoH URL as a UDP address and fail.
func TestNewWithOptionsPoolsOnlyUDPResolvers(t *testing.T) {
	udp := newFakeResolver(t, dns.RcodeSuccess)
	doh := newFakeDoHResolver(t, dns.RcodeSuccess)
	client, err := NewWithOptions(Options{
		BaseResolvers: []string{
			udp.Addr(),
			"tcp:" + freeUDPAddr(t),
			"dot:" + freeUDPAddr(t),
			doh.ResolverString("post"),
		},
		MaxRetries:            1,
		ConnectionPoolThreads: 2,
	})
	require.NoError(t, err)
	t.Cleanup(client.Close)
	require.Len(t, client.udpConnPool.Map, 1)
	require.Contains(t, client.udpConnPool.Map, udp.Addr())
}
