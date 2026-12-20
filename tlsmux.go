package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"
)

const (
	alpnDoT  = "dot"
	alpnHTTP = "http/1.1"

	// tlsMuxHandshakeTimeout bounds the TLS handshake plus, for clients that
	// negotiate no ALPN protocol, the wait for the first application byte.
	tlsMuxHandshakeTimeout = 10 * time.Second
)

// tlsMux terminates TLS on a single listener (typically :443) and hands each
// connection to either the DoT listener or the HTTP listener.
//
// Routing order:
//  1. ALPN "dot" -> DoT; ALPN "http/1.1" -> HTTP.
//  2. No ALPN: peek at the first byte. HTTP/1.x requests start with an
//     upper-case method name; DNS over TCP starts with a two-byte length
//     prefix whose high byte is 0x00 for any realistic query. So 'A'-'Z'
//     means HTTP and anything else means DNS.
type tlsMux struct {
	ln     net.Listener
	config *tls.Config

	// requireDoTClientCert rejects DoT connections without a verified client
	// certificate. The shared config can only use VerifyClientCertIfGiven,
	// because HTTP clients of the policy API do not present certificates.
	requireDoTClientCert bool

	DoT  *chanListener
	HTTP *chanListener
}

func newTLSMux(ln net.Listener, config *tls.Config, requireDoTClientCert bool) *tlsMux {
	cfg := config.Clone()
	cfg.NextProtos = []string{alpnDoT, alpnHTTP}
	return &tlsMux{
		ln:                   ln,
		config:               cfg,
		requireDoTClientCert: requireDoTClientCert,
		DoT:                  newChanListener(ln.Addr()),
		HTTP:                 newChanListener(ln.Addr()),
	}
}

// Serve accepts connections until the underlying listener is closed.
func (m *tlsMux) Serve() error {
	defer m.DoT.Close()
	defer m.HTTP.Close()

	for {
		conn, err := m.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			// Transient errors such as EMFILE: back off instead of exiting.
			slog.Warn("TLS mux accept failed", "err", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}
		go m.route(conn)
	}
}

func (m *tlsMux) Close() error {
	return m.ln.Close()
}

func (m *tlsMux) route(raw net.Conn) {
	conn := tls.Server(raw, m.config)
	_ = conn.SetDeadline(time.Now().Add(tlsMuxHandshakeTimeout))
	if err := conn.Handshake(); err != nil {
		slog.Debug("TLS mux handshake failed", "remote", raw.RemoteAddr().String(), "err", err)
		_ = conn.Close()
		return
	}
	state := conn.ConnectionState()

	switch state.NegotiatedProtocol {
	case alpnDoT:
		_ = conn.SetDeadline(time.Time{})
		m.deliverDoT(conn, state)
	case alpnHTTP:
		_ = conn.SetDeadline(time.Time{})
		m.HTTP.deliver(conn)
	default:
		reader := bufio.NewReader(conn)
		first, err := reader.Peek(1)
		_ = conn.SetDeadline(time.Time{})
		if err != nil {
			_ = conn.Close()
			return
		}
		peeked := &peekedConn{Conn: conn, tls: conn, reader: reader}
		if looksLikeHTTP(first[0]) {
			m.HTTP.deliver(peeked)
		} else {
			m.deliverDoT(peeked, state)
		}
	}
}

func (m *tlsMux) deliverDoT(conn net.Conn, state tls.ConnectionState) {
	if m.requireDoTClientCert && len(state.VerifiedChains) == 0 {
		slog.Info("Rejected DoT connection without client certificate", "remote", conn.RemoteAddr().String())
		_ = conn.Close()
		return
	}
	m.DoT.deliver(conn)
}

func looksLikeHTTP(first byte) bool {
	return first >= 'A' && first <= 'Z'
}

// peekedConn replays bytes buffered while sniffing the protocol.
type peekedConn struct {
	net.Conn
	tls    *tls.Conn
	reader *bufio.Reader
}

func (c *peekedConn) Read(p []byte) (int, error) {
	return c.reader.Read(p)
}

func (c *peekedConn) ConnectionState() tls.ConnectionState {
	return c.tls.ConnectionState()
}

// chanListener is a net.Listener whose connections are supplied by tlsMux.
type chanListener struct {
	addr      net.Addr
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

func newChanListener(addr net.Addr) *chanListener {
	return &chanListener{
		addr:   addr,
		conns:  make(chan net.Conn),
		closed: make(chan struct{}),
	}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case conn := <-l.conns:
		return conn, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *chanListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *chanListener) Addr() net.Addr {
	return l.addr
}

func (l *chanListener) deliver(conn net.Conn) {
	select {
	case l.conns <- conn:
	case <-l.closed:
		_ = conn.Close()
	}
}

type tlsStateContextKey struct{}

// tlsStateConnContext records the TLS state of connections handed over by
// tlsMux. http.Server only fills Request.TLS for *tls.Conn, not for
// peekedConn, so handlers read it from the context instead.
func tlsStateConnContext(ctx context.Context, conn net.Conn) context.Context {
	if stater, ok := conn.(interface{ ConnectionState() tls.ConnectionState }); ok {
		state := stater.ConnectionState()
		return context.WithValue(ctx, tlsStateContextKey{}, &state)
	}
	return ctx
}

func requestTLSState(req *http.Request) *tls.ConnectionState {
	if state, ok := req.Context().Value(tlsStateContextKey{}).(*tls.ConnectionState); ok {
		return state
	}
	return req.TLS
}

// newTLSMuxHTTPServer returns the HTTP server for the mux's HTTP side, with
// the same timeouts as the standalone policy API.
func newTLSMuxHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ConnContext:       tlsStateConnContext,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}
