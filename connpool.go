package retryabledns

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// ConnPool reuses the UDP sockets of queries to one resolver. A query takes an
// idle socket, or opens one when none is idle, so the pool never limits the
// queries in flight; after the reply the socket is kept for the next query,
// up to the size of the pool. A socket whose exchange failed is closed, since
// a late reply could still be on its way to it.
type ConnPool struct {
	resolver NetworkResolver
	size     int

	mu     sync.Mutex
	idle   []*dns.Conn
	conns  map[*dns.Conn]struct{} // every open socket, idle or in use
	closed bool
}

// NewConnPool returns a pool that keeps up to poolSize idle sockets to
// resolver. Sockets are opened by the queries that need them.
func NewConnPool(resolver NetworkResolver, poolSize int) (*ConnPool, error) {
	return &ConnPool{
		resolver: resolver,
		size:     max(poolSize, 1),
		conns:    make(map[*dns.Conn]struct{}),
	}, nil
}

// LocalAddrs returns the local addresses of the sockets the pool has open at
// the moment, idle or in use. Sockets are opened as queries need them, so it
// is empty before the first query.
func (cp *ConnPool) LocalAddrs() []*net.UDPAddr {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	addrs := make([]*net.UDPAddr, 0, len(cp.conns))
	for conn := range cp.conns {
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			addrs = append(addrs, addr)
		}
	}
	return addrs
}

func (cp *ConnPool) Resolver() NetworkResolver {
	return cp.resolver
}

// Exchange sends msg to the resolver of the pool and reads the reply, within
// the deadline of ctx and until it is done. New sockets are opened with
// client's dialer.
func (cp *ConnPool) Exchange(ctx context.Context, client *dns.Client, msg *dns.Msg) (r *dns.Msg, rtt time.Duration, err error) {
	conn, err := cp.get(ctx, client)
	if err != nil {
		return nil, 0, err
	}
	start := time.Now()
	r, reusable, err := exchangeConn(ctx, client, msg, conn)
	cp.put(conn, reusable && err == nil)
	return r, time.Since(start), err
}

// Close closes every socket of the pool, interrupting the exchanges using
// them. Exchanges after Close fail with context.Canceled.
func (cp *ConnPool) Close() {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if cp.closed {
		return
	}
	cp.closed = true
	for conn := range cp.conns {
		_ = conn.Close()
	}
	cp.conns = nil
	cp.idle = nil
}

// get returns an idle socket, or a new one.
func (cp *ConnPool) get(ctx context.Context, client *dns.Client) (*dns.Conn, error) {
	cp.mu.Lock()
	if cp.closed {
		cp.mu.Unlock()
		return nil, context.Canceled
	}
	if n := len(cp.idle); n > 0 {
		conn := cp.idle[n-1]
		cp.idle[n-1] = nil
		cp.idle = cp.idle[:n-1]
		cp.mu.Unlock()
		return conn, nil
	}
	cp.mu.Unlock()

	conn, err := client.DialContext(ctx, cp.resolver.String())
	if err != nil {
		return nil, err
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if cp.closed {
		_ = conn.Close()
		return nil, context.Canceled
	}
	cp.conns[conn] = struct{}{}
	return conn, nil
}

// put returns conn to the pool after an exchange: kept for the next one when
// reuse is true and the pool has room, closed otherwise.
func (cp *ConnPool) put(conn *dns.Conn, reuse bool) {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if cp.closed {
		// Close already closed it
		return
	}
	if reuse && len(cp.idle) < cp.size {
		cp.idle = append(cp.idle, conn)
		return
	}
	delete(cp.conns, conn)
	_ = conn.Close()
}
