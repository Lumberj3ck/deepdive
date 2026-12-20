package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"io"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type testPKI struct {
	roots      *x509.CertPool
	server     tls.Certificate
	clientCert tls.Certificate
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "deepdive test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	issue := func(serial int64, template *x509.Certificate) tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		template.SerialNumber = big.NewInt(serial)
		template.NotBefore = time.Now().Add(-time.Hour)
		template.NotAfter = time.Now().Add(time.Hour)
		template.KeyUsage = x509.KeyUsageDigitalSignature
		der, err := x509.CreateCertificate(rand.Reader, template, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	}

	roots := x509.NewCertPool()
	roots.AddCert(caCert)
	return testPKI{
		roots: roots,
		server: issue(2, &x509.Certificate{
			Subject:     pkix.Name{CommonName: "localhost"},
			DNSNames:    []string{"localhost"},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}),
		clientCert: issue(3, &x509.Certificate{
			Subject:     pkix.Name{CommonName: "client"},
			ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}),
	}
}

// testDNSHandler answers every A query with 192.0.2.1 and a 300 s TTL.
func testDNSHandler(w dns.ResponseWriter, req *dns.Msg) {
	msg := new(dns.Msg)
	msg.SetReply(req)
	if len(req.Question) == 1 {
		msg.Answer = append(msg.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP("192.0.2.1"),
		})
	}
	_ = w.WriteMsg(msg)
}

// startTestTLSMux starts a mux on 127.0.0.1 serving DoT, DoH and a fake
// policy API at /api, and returns its address.
func startTestTLSMux(t *testing.T, pki testPKI, mtls bool) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{pki.server}, MinVersion: tls.VersionTLS12}
	if mtls {
		config.ClientAuth = tls.VerifyClientCertIfGiven
		config.ClientCAs = pki.roots
	}
	mux := newTLSMux(ln, config, mtls)

	httpMux := http.NewServeMux()
	httpMux.Handle(dohPath, &dohHandler{dns: dns.HandlerFunc(testDNSHandler), requireClientCert: mtls})
	httpMux.HandleFunc("/api", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "policy")
	})
	httpServer := newTLSMuxHTTPServer(httpMux)

	dotStarted := make(chan struct{})
	dotServer := &dns.Server{
		Net:               "tcp-tls",
		Listener:          mux.DoT,
		Handler:           dns.HandlerFunc(testDNSHandler),
		NotifyStartedFunc: func() { close(dotStarted) },
	}

	go func() { _ = mux.Serve() }()
	go func() { _ = dotServer.ActivateAndServe() }()
	go func() { _ = httpServer.Serve(mux.HTTP) }()
	<-dotStarted

	t.Cleanup(func() {
		_ = mux.Close()
		_ = httpServer.Close()
		_ = dotServer.Shutdown()
	})
	return ln.Addr().String()
}

func clientTLSConfig(pki testPKI, nextProtos []string, withClientCert bool) *tls.Config {
	config := &tls.Config{RootCAs: pki.roots, ServerName: "localhost", NextProtos: nextProtos}
	if withClientCert {
		config.Certificates = []tls.Certificate{pki.clientCert}
	}
	return config
}

func dotExchange(addr string, config *tls.Config) (*dns.Msg, error) {
	client := &dns.Client{Net: "tcp-tls", TLSConfig: config, Timeout: 3 * time.Second}
	resp, _, err := client.Exchange(NewMsg("example.com", dns.Type(dns.TypeA)), addr)
	return resp, err
}

func httpsClient(config *tls.Config) *http.Client {
	return &http.Client{
		Timeout:   3 * time.Second,
		Transport: &http.Transport{TLSClientConfig: config},
	}
}

func assertTestAnswer(t *testing.T, resp *dns.Msg) {
	t.Helper()
	if len(resp.Answer) != 1 {
		t.Fatalf("answer = %v, want one A record", resp.Answer)
	}
	a, ok := resp.Answer[0].(*dns.A)
	if !ok || !a.A.Equal(net.ParseIP("192.0.2.1")) {
		t.Fatalf("answer = %v, want 192.0.2.1", resp.Answer[0])
	}
}

func TestTLSMuxRoutesDoT(t *testing.T) {
	pki := newTestPKI(t)
	addr := startTestTLSMux(t, pki, false)

	for name, protos := range map[string][]string{
		"alpn dot": {alpnDoT},
		"no alpn":  nil,
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := dotExchange(addr, clientTLSConfig(pki, protos, false))
			if err != nil {
				t.Fatal(err)
			}
			assertTestAnswer(t, resp)
		})
	}
}

func TestTLSMuxRoutesHTTP(t *testing.T) {
	pki := newTestPKI(t)
	addr := startTestTLSMux(t, pki, false)

	for name, protos := range map[string][]string{
		"alpn http/1.1":   {alpnHTTP},
		"alpn h2 or http": {"h2", alpnHTTP},
		"no alpn":         nil,
	} {
		t.Run(name, func(t *testing.T) {
			resp, err := httpsClient(clientTLSConfig(pki, protos, false)).Get("https://" + addr + "/api")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			if resp.StatusCode != http.StatusOK || string(body) != "policy" {
				t.Fatalf("got %d %q, want 200 \"policy\"", resp.StatusCode, body)
			}
		})
	}
}

func TestTLSMuxDoH(t *testing.T) {
	pki := newTestPKI(t)
	addr := startTestTLSMux(t, pki, false)
	client := httpsClient(clientTLSConfig(pki, []string{alpnHTTP}, false))

	query := NewMsg("example.com", dns.Type(dns.TypeA))
	query.Id = 0
	wire, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}

	check := func(t *testing.T, resp *http.Response) {
		t.Helper()
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); ct != dohContentType {
			t.Fatalf("Content-Type = %q", ct)
		}
		if cc := resp.Header.Get("Cache-Control"); cc != "max-age=300" {
			t.Fatalf("Cache-Control = %q, want max-age=300", cc)
		}
		body, _ := io.ReadAll(resp.Body)
		msg := new(dns.Msg)
		if err := msg.Unpack(body); err != nil {
			t.Fatal(err)
		}
		assertTestAnswer(t, msg)
	}

	t.Run("GET", func(t *testing.T) {
		resp, err := client.Get("https://" + addr + dohPath + "?dns=" + base64.RawURLEncoding.EncodeToString(wire))
		if err != nil {
			t.Fatal(err)
		}
		check(t, resp)
	})
	t.Run("POST", func(t *testing.T) {
		resp, err := client.Post("https://"+addr+dohPath, dohContentType, bytes.NewReader(wire))
		if err != nil {
			t.Fatal(err)
		}
		check(t, resp)
	})

	for name, tc := range map[string]struct {
		method, url, contentType string
		body                     []byte
		want                     int
	}{
		"missing param":   {http.MethodGet, dohPath, "", nil, http.StatusBadRequest},
		"bad base64":      {http.MethodGet, dohPath + "?dns=!!!", "", nil, http.StatusBadRequest},
		"garbage message": {http.MethodPost, dohPath, dohContentType, []byte{1, 2, 3}, http.StatusBadRequest},
		"wrong type":      {http.MethodPost, dohPath, "application/json", wire, http.StatusUnsupportedMediaType},
		"wrong method":    {http.MethodPut, dohPath, dohContentType, wire, http.StatusMethodNotAllowed},
	} {
		t.Run(name, func(t *testing.T) {
			req, err := http.NewRequest(tc.method, "https://"+addr+tc.url, bytes.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if tc.contentType != "" {
				req.Header.Set("Content-Type", tc.contentType)
			}
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.want)
			}
		})
	}
}

func TestTLSMuxMTLS(t *testing.T) {
	pki := newTestPKI(t)
	addr := startTestTLSMux(t, pki, true)

	t.Run("DoT without client cert is rejected", func(t *testing.T) {
		for _, protos := range [][]string{{alpnDoT}, nil} {
			if _, err := dotExchange(addr, clientTLSConfig(pki, protos, false)); err == nil {
				t.Fatalf("alpn %v: exchange succeeded without a client certificate", protos)
			}
		}
	})
	t.Run("DoT with client cert", func(t *testing.T) {
		resp, err := dotExchange(addr, clientTLSConfig(pki, []string{alpnDoT}, true))
		if err != nil {
			t.Fatal(err)
		}
		assertTestAnswer(t, resp)
	})
	t.Run("policy API needs no client cert", func(t *testing.T) {
		for _, protos := range [][]string{{alpnHTTP}, nil} {
			resp, err := httpsClient(clientTLSConfig(pki, protos, false)).Get("https://" + addr + "/api")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("alpn %v: status = %d, want 200", protos, resp.StatusCode)
			}
		}
	})
	t.Run("DoH needs client cert", func(t *testing.T) {
		wire, _ := NewMsg("example.com", dns.Type(dns.TypeA)).Pack()
		url := "https://" + addr + dohPath + "?dns=" + base64.RawURLEncoding.EncodeToString(wire)
		for _, tc := range []struct {
			protos   []string
			withCert bool
			want     int
		}{
			{[]string{alpnHTTP}, false, http.StatusForbidden},
			{nil, false, http.StatusForbidden},
			{[]string{alpnHTTP}, true, http.StatusOK},
			{nil, true, http.StatusOK},
		} {
			resp, err := httpsClient(clientTLSConfig(pki, tc.protos, tc.withCert)).Get(url)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want {
				t.Fatalf("alpn %v, cert %v: status = %d, want %d", tc.protos, tc.withCert, resp.StatusCode, tc.want)
			}
		}
	})
}

func TestLooksLikeHTTP(t *testing.T) {
	for _, method := range []string{"GET", "POST", "PUT", "DELETE", "HEAD", "OPTIONS", "PATCH", "PRI"} {
		if !looksLikeHTTP(method[0]) {
			t.Errorf("%s not detected as HTTP", method)
		}
	}
	// DNS over TCP: two-byte length prefix, high byte 0 for queries < 256 bytes.
	for _, first := range []byte{0x00, 0x01, 0x02} {
		if looksLikeHTTP(first) {
			t.Errorf("DNS length byte %#x detected as HTTP", first)
		}
	}
}
