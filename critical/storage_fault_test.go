package critical_test

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// databaseLink controls only the external PostgreSQL transport. AuthKit's
// cloned schema pools still traverse it. It does not return invented query,
// authenticator or permission results.
type databaseLink struct {
	listener    net.Listener
	target      string
	mu          sync.Mutex
	closed      bool
	connections map[net.Conn]struct{}
}

func newDatabaseLink(t *testing.T, target string) *databaseLink {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	noError(t, err)
	p := &databaseLink{listener: listener, target: target, connections: map[net.Conn]struct{}{}}
	t.Cleanup(p.cut)
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go p.relay(client)
		}
	}()
	return p
}

func (p *databaseLink) relay(client net.Conn) {
	server, err := net.DialTimeout("tcp", p.target, time.Second)
	if err != nil {
		_ = client.Close()
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		_ = client.Close()
		_ = server.Close()
		return
	}
	p.connections[client] = struct{}{}
	p.connections[server] = struct{}{}
	p.mu.Unlock()
	defer func() {
		_ = client.Close()
		_ = server.Close()
		p.mu.Lock()
		delete(p.connections, client)
		delete(p.connections, server)
		p.mu.Unlock()
	}()
	done := make(chan struct{})
	go func() { _, _ = io.Copy(server, client); _ = server.Close(); close(done) }()
	_, _ = io.Copy(client, server)
	_ = client.Close()
	<-done
}

func (p *databaseLink) cut() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return
	}
	p.closed = true
	_ = p.listener.Close()
	for c := range p.connections {
		_ = c.Close()
	}
}

// lateLink relays Redis and, once armed, holds the reply to the first
// command naming match for late: a reply lost past the client's wait while
// Redis has run the command. It invents no reply.
type lateLink struct {
	listener net.Listener
	target   string
	match    []byte
	late     time.Duration
	armed    atomic.Bool
	held     atomic.Int32
}

func newLateLink(t *testing.T, target string, match []byte, late time.Duration) *lateLink {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	noError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	l := &lateLink{listener: listener, target: target, match: match, late: late}
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			go l.relay(client)
		}
	}()
	return l
}

func (l *lateLink) relay(client net.Conn) {
	server, err := net.DialTimeout("tcp", l.target, time.Second)
	if err != nil {
		_ = client.Close()
		return
	}
	defer func() { _ = client.Close(); _ = server.Close() }()
	var hold atomic.Bool
	go func() {
		defer func() { _ = server.Close() }()
		buf := make([]byte, 32<<10)
		for {
			n, err := client.Read(buf)
			if n > 0 {
				if bytes.Contains(buf[:n], l.match) && l.armed.CompareAndSwap(true, false) {
					hold.Store(true)
				}
				if _, err := server.Write(buf[:n]); err != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	buf := make([]byte, 32<<10)
	for {
		n, err := server.Read(buf)
		if n > 0 {
			if hold.CompareAndSwap(true, false) {
				l.held.Add(1)
				time.Sleep(l.late)
			}
			if _, err := client.Write(buf[:n]); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}
