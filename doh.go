package main

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"strings"

	"github.com/miekg/dns"
)

const (
	dohPath        = "/dns-query"
	dohContentType = "application/dns-message"
	dohNet         = "doh"
	maxDoHMsgSize  = dns.MaxMsgSize
)

// dohHandler serves DNS over HTTPS (RFC 8484) by passing each query to a
// regular dns.Handler.
type dohHandler struct {
	dns dns.Handler

	// requireClientCert mirrors the DoT mTLS setting so that DoH can't be
	// used to bypass it.
	requireClientCert bool
}

func (h *dohHandler) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if h.requireClientCert {
		state := requestTLSState(req)
		if state == nil || len(state.VerifiedChains) == 0 {
			http.Error(w, "client certificate required", http.StatusForbidden)
			return
		}
	}

	var wire []byte
	switch req.Method {
	case http.MethodGet:
		param := req.URL.Query().Get("dns")
		if param == "" {
			http.Error(w, "missing dns parameter", http.StatusBadRequest)
			return
		}
		// RFC 8484 uses unpadded base64url; tolerate padding anyway.
		decoded, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(param, "="))
		if err != nil {
			http.Error(w, "invalid dns parameter", http.StatusBadRequest)
			return
		}
		wire = decoded
	case http.MethodPost:
		mediaType, _, err := mime.ParseMediaType(req.Header.Get("Content-Type"))
		if err != nil || mediaType != dohContentType {
			http.Error(w, "unsupported content type", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, req.Body, maxDoHMsgSize))
		if err != nil {
			var tooLarge *http.MaxBytesError
			if errors.As(err, &tooLarge) {
				http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
				return
			}
			http.Error(w, "failed to read body", http.StatusBadRequest)
			return
		}
		wire = body
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	query := new(dns.Msg)
	if err := query.Unpack(wire); err != nil {
		http.Error(w, "invalid DNS message", http.StatusBadRequest)
		return
	}

	rw := &dohResponseWriter{remote: dohAddr(req.RemoteAddr)}
	if local, ok := req.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		rw.local = local
	} else {
		rw.local = dohAddr("")
	}
	h.dns.ServeDNS(rw, query)
	if rw.msg == nil {
		http.Error(w, "no DNS response", http.StatusInternalServerError)
		return
	}

	packed, err := rw.msg.Pack()
	if err != nil {
		http.Error(w, "failed to pack DNS response", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", dohContentType)
	if maxAge, ok := dohCacheMaxAge(rw.msg); ok {
		w.Header().Set("Cache-Control", fmt.Sprintf("max-age=%d", maxAge))
	}
	_, _ = w.Write(packed)
}

// dohCacheMaxAge returns the smallest TTL in the answer and authority
// sections, as RFC 8484 section 5.1 recommends for HTTP caching.
func dohCacheMaxAge(msg *dns.Msg) (uint32, bool) {
	found := false
	var minTTL uint32
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns} {
		for _, rr := range section {
			ttl := rr.Header().Ttl
			if !found || ttl < minTTL {
				minTTL = ttl
				found = true
			}
		}
	}
	return minTTL, found
}

// dohAddr is the client address of a DoH request. Its network name lets the
// resolver's metrics and history tell DoH apart from UDP and TCP.
type dohAddr string

func (a dohAddr) Network() string { return dohNet }
func (a dohAddr) String() string  { return string(a) }

// dohResponseWriter captures the reply of a dns.Handler for one DoH request.
type dohResponseWriter struct {
	local  net.Addr
	remote net.Addr
	msg    *dns.Msg
}

func (w *dohResponseWriter) LocalAddr() net.Addr  { return w.local }
func (w *dohResponseWriter) RemoteAddr() net.Addr { return w.remote }

func (w *dohResponseWriter) WriteMsg(msg *dns.Msg) error {
	w.msg = msg
	return nil
}

func (w *dohResponseWriter) Write(wire []byte) (int, error) {
	msg := new(dns.Msg)
	if err := msg.Unpack(wire); err != nil {
		return 0, err
	}
	w.msg = msg
	return len(wire), nil
}

func (w *dohResponseWriter) Close() error        { return nil }
func (w *dohResponseWriter) TsigStatus() error   { return nil }
func (w *dohResponseWriter) TsigTimersOnly(bool) {}
func (w *dohResponseWriter) Hijack()             {}
