package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

func loadCertPool(path string) (*x509.CertPool, error) {
	pemData, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		return nil, fmt.Errorf("no certificates found in %s", path)
	}

	return pool, nil
}

func main() {
	certFile := flag.String("cert", "/etc/fullchain.pem", "TLS certificate chain")
	privKeyFile := flag.String("privkey", "/etc/privkey.pem", "TLS private key")
	clientCaFile := flag.String("clientCa", "", "CA certificate used to verify mTLS clients; empty disables mTLS")

	host := flag.String("bind", "127.0.0.1:5356", "DNS server bind address")
	tlsBind := flag.String("tls-bind", "", "Shared TLS listener for DoT, DoH ("+dohPath+") and, when -policy-bind is the same address, the policy API, e.g. :443; empty disables it")
	rootServer := flag.String("root-server", "", "IPv4 address of a custom root server; empty uses the public DNS roots")
	adminUser := flag.String("admin-user", "admin", "Admin dashboard username")
	adminPassword := flag.String("admin-password", "", "Admin dashboard password; empty disables the dashboard")
	adminHost := flag.String("admin-bind", "127.0.0.1:8080", "Admin dashboard bind address")
	policyToken := flag.String("policy-token", "", "Policy API token; empty disables the API")
	policyHost := flag.String("policy-bind", "127.0.0.1:8081", "Policy API bind address")
	metricsBind := flag.String("metrics-bind", "", "Where to start listening for prom server requests. If not specified, will not be listening")

	flag.Parse()
	if *rootServer != "" {
		rootHints, err := rootHintsForServer(*rootServer)
		if err != nil {
			slog.Error("Invalid custom root server", "err", err)
			os.Exit(2)
		}
		safeBelt = rootHints
		slog.Info("Using custom DNS root", "server", *rootServer)
	}

	// dnsTLSConfig is nil when the certificate can't be loaded; DoT is then
	// disabled, as before.
	var dnsTLSConfig *tls.Config
	var clientCAs *x509.CertPool
	mtls := *clientCaFile != ""
	cert, certErr := tls.LoadX509KeyPair(*certFile, *privKeyFile)
	if certErr == nil {
		dnsTLSConfig = &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}
		if mtls {
			pool, err := loadCertPool(*clientCaFile)
			if err != nil {
				log.Fatal(err)
			}
			clientCAs = pool
			dnsTLSConfig.ClientAuth = tls.RequireAndVerifyClientCert
			dnsTLSConfig.ClientCAs = clientCAs
		}
	}

	udpServer := dns.Server{Addr: *host, Net: "udp"}
	history := NewRequestHistory(500)
	policy, err := NewDomainPolicy()
	if err != nil {
		slog.Error("Failed to load domain policies", "err", err)
		os.Exit(1)
	}
	resolver := NewResolver()
	resolver.History = history
	resolver.DomainPolicy = policy
	var metricsRegistry *prometheus.Registry
	if *metricsBind != "" {
		metricsRegistry = prometheus.NewRegistry()
		metricsRegistry.MustRegister(
			collectors.NewGoCollector(),
			collectors.NewProcessCollector(collectors.ProcessCollectorOpts{}),
		)
		resolver.Metrics = newResolverMetrics(metricsRegistry, resolver.Cache)
	}
	dns.HandleFunc(".", resolver.handleAll)

	// stopped receives the name of a DNS or metrics listener that exits; the
	// process then exits so a supervisor can restart it. Buffered so that
	// senders never block.
	stopped := make(chan string, 8)

	if *adminPassword == "" {
		slog.Info("Admin dashboard disabled; set -admin-password to enable it")
	} else {
		adminServer := &http.Server{
			Addr:              *adminHost,
			Handler:           newAdminHandler(history, *adminUser, *adminPassword),
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if err := adminServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("Admin dashboard failed", "err", err)
			}
		}()
		slog.Info("Started admin dashboard", "host", *adminHost, "user", *adminUser)
	}

	policyOnTLSMux := *policyToken != "" && *tlsBind != "" && *policyHost == *tlsBind
	if *policyToken == "" {
		slog.Info("Policy API disabled; set -policy-token to enable it")
	} else if !policyOnTLSMux {
		policyServer := newPolicyServer(*policyHost, policy, *policyToken)

		if strings.HasSuffix(*policyHost, ":443") {
			go func() {
				if err := policyServer.ListenAndServeTLS(*certFile, *privKeyFile); err != nil && !errors.Is(err, http.ErrServerClosed) {
					slog.Error("Policy API failed", "err", err)
				}
			}()
		} else {
			go func() {
				if err := policyServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
					slog.Error("Policy API failed", "err", err)
				}
			}()
		}
		slog.Info("Started policy API", "host", *policyHost)
	}

	go func() {
		if err := udpServer.ListenAndServe(); err != nil {
			slog.Error("UDP server failed", "err", err)
		}
		stopped <- "udp"
	}()
	slog.Info("Started udp servers at: ", "host", *host)

	if dnsTLSConfig != nil {
		tcpTlsServer := dns.Server{Addr: *host, Net: "tcp-tls", TLSConfig: dnsTLSConfig}
		go func() {
			if err := tcpTlsServer.ListenAndServe(); err != nil {
				slog.Error("DoT server failed", "err", err)
			}
			stopped <- "tcp-tls"
		}()
		slog.Info("Started tcp tls servers at: ", "host", *host, "mtls", mtls)
	} else {
		slog.Info("Couldn't start tcp tls server: ", "err", certErr)
	}

	if *tlsBind != "" {
		if dnsTLSConfig == nil {
			log.Fatalf("-tls-bind %s needs a TLS certificate: %v", *tlsBind, certErr)
		}
		ln, err := net.Listen("tcp", *tlsBind)
		if err != nil {
			log.Fatalf("Couldn't listen on -tls-bind %s: %v", *tlsBind, err)
		}

		// HTTP clients of the policy API don't present client certificates,
		// so the shared listener only verifies them when given; the mux and
		// the DoH handler enforce them for DNS traffic.
		muxTLSConfig := dnsTLSConfig.Clone()
		if mtls {
			muxTLSConfig.ClientAuth = tls.VerifyClientCertIfGiven
		}
		mux := newTLSMux(ln, muxTLSConfig, mtls)

		httpMux := http.NewServeMux()
		httpMux.Handle(dohPath, &dohHandler{dns: dns.HandlerFunc(resolver.handleAll), requireClientCert: mtls})
		if policyOnTLSMux {
			httpMux.Handle("/", newPolicyHandler(policy, *policyToken))
		}
		httpServer := newTLSMuxHTTPServer(httpMux)
		dotServer := dns.Server{Net: "tcp-tls", Listener: mux.DoT}

		go func() {
			if err := mux.Serve(); err != nil {
				slog.Error("TLS mux failed", "err", err)
			}
			stopped <- "tls-mux"
		}()
		go func() {
			if err := dotServer.ActivateAndServe(); err != nil {
				slog.Error("Shared DoT server failed", "err", err)
			}
			stopped <- "tls-mux dot"
		}()
		go func() {
			if err := httpServer.Serve(mux.HTTP); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error("Shared HTTPS server failed", "err", err)
			}
			stopped <- "tls-mux https"
		}()
		slog.Info("Started shared TLS listener", "host", *tlsBind, "dot", true, "doh", dohPath, "policy", policyOnTLSMux, "mtls", mtls)
	}

	if len(*metricsBind) != 0 {
		mux := http.NewServeMux()
		mux.Handle("/metrics", promhttp.HandlerFor(metricsRegistry, promhttp.HandlerOpts{}))

		metricsServer := http.Server{
			Addr:    *metricsBind,
			Handler: mux,
		}

		go func() {
			slog.Info("Started prometheus client at ", "addr", metricsServer.Addr)
			if err := metricsServer.ListenAndServe(); err != nil {
				slog.Error("Metrics server failed", "err", err)
			}
			stopped <- "metrics"
		}()
	}

	name := <-stopped
	slog.Error("Listener stopped, exiting", "listener", name)
	os.Exit(1)
}
