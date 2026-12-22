package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"database/sql"

	"github.com/miekg/dns"
	_ "modernc.org/sqlite"

	// Embed the time zone database: daily_allow windows use IANA zones and
	// the server may not have tzdata installed.
	_ "time/tzdata"
)

const policyAPIPath = "/api/v1/policies/domains"

var errPolicyRevisionConflict = errors.New("policy revision conflict")

type policyDocument struct {
	Revision       uint64          `json:"revision"`
	BlockedDomains []BlockedDomain `json:"blocked_domains"`
}

type DomainPolicy struct {
	mu       sync.RWMutex
	revision uint64
	blocked  map[string]blockRule
	db       *sql.DB
}

// blockRule is a validated BlockedDomain, ready for lookups.
type blockRule struct {
	domain     BlockedDomain
	dailyAllow *dailyWindow
}

// dailyWindow is a parsed DailyAllow.
type dailyWindow struct {
	startHour, startMinute int
	duration               time.Duration
	location               *time.Location
}

const maxDailyAllowMinutes = 24*60 - 1

func NewDomainPolicy() (*DomainPolicy, error) {
	policy := &DomainPolicy{blocked: make(map[string]blockRule)}
	conn, err := sql.Open("sqlite", "policy.db")

	if err != nil {
		return nil, err
	}
	policy.db = conn

	_, err = conn.Exec("create table if not exists policies (id integer not null, primary key (id));")

	if err != nil {
		conn.Close()
		return nil, err
	}
	_, err = conn.Exec("create table if not exists blocked_domains (id integer not null, domain string not null, policy integer not null, block_since integer not null, foreign key (policy) references  policies(id), primary key (id), unique (policy, domain));")
	if err != nil {
		conn.Close()
		return nil, err
	}

	if err := migrateDailyAllowColumns(conn); err != nil {
		conn.Close()
		return nil, err
	}

	var id uint64
	err = conn.QueryRow("select coalesce(max(id), 0) from policies;").Scan(&id)
	if err != nil {
		conn.Close()
		return nil, err
	}
	policy.revision = id
	rows, err := conn.Query("select b.domain, b.block_since, b.allow_start, b.allow_duration_minutes, b.allow_time_zone from policies p join blocked_domains b on (p.id = b.policy) where policy = ?", policy.revision)

	if err != nil {
		return nil, fmt.Errorf("Failed to load blocked domains: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var domain string
		var block_since int64
		var allowStart, allowTimeZone sql.NullString
		var allowDuration sql.NullInt64
		if err := rows.Scan(&domain, &block_since, &allowStart, &allowDuration, &allowTimeZone); err != nil {
			conn.Close()
			return nil, fmt.Errorf("Failed to load blocked domains: %w", err)
		}
		entry := BlockedDomain{Domain: domain, Block_since: block_since}
		if allowStart.Valid {
			entry.DailyAllow = &DailyAllow{
				Start:           allowStart.String,
				DurationMinutes: int(allowDuration.Int64),
				TimeZone:        allowTimeZone.String,
			}
		}
		rule, err := newBlockRule(entry)
		if err != nil {
			conn.Close()
			return nil, fmt.Errorf("Failed to load blocked domain %q: %w", domain, err)
		}
		policy.blocked[domain] = rule
	}

	if rows.Err() != nil {
		return nil, fmt.Errorf("Failed to load blocked domains: %w", rows.Err())
	}
	return policy, nil
}

// migrateDailyAllowColumns adds the daily_allow columns to databases created
// before they existed.
func migrateDailyAllowColumns(conn *sql.DB) error {
	rows, err := conn.Query("pragma table_info(blocked_domains);")
	if err != nil {
		return err
	}
	existing := make(map[string]bool)
	for rows.Next() {
		var (
			cid        int
			name, kind string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &kind, &notNull, &defaultVal, &pk); err != nil {
			rows.Close()
			return err
		}
		existing[name] = true
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}

	for _, column := range []struct{ name, definition string }{
		{"allow_start", "text"},
		{"allow_duration_minutes", "integer"},
		{"allow_time_zone", "text"},
	} {
		if existing[column.name] {
			continue
		}
		if _, err := conn.Exec("alter table blocked_domains add column " + column.name + " " + column.definition + ";"); err != nil {
			return fmt.Errorf("adding column %s: %w", column.name, err)
		}
	}
	return nil
}

func (p *DomainPolicy) IsAllowed(domain string) bool {
	allowed, _ := p.Check(domain, time.Now())
	return allowed
}

// Check reports whether domain may be resolved at now. When it is allowed
// only because of a temporary unblock or a daily window, until is when the
// block applies again; otherwise until is zero.
func (p *DomainPolicy) Check(domain string, now time.Time) (allowed bool, until time.Time) {
	if p == nil {
		return true, time.Time{}
	}
	domain, err := normalizeDomain(domain)
	if err != nil {
		return false, time.Time{}
	}

	p.mu.RLock()
	defer p.mu.RUnlock()
	for blocked, rule := range p.blocked {
		if domain != blocked && !strings.HasSuffix(domain, "."+blocked) {
			continue
		}
		ruleUntil, ok := rule.allowedUntil(now)
		if !ok {
			return false, time.Time{}
		}
		if until.IsZero() || ruleUntil.Before(until) {
			until = ruleUntil
		}
	}
	return true, until
}

// allowedUntil reports whether the rule lets its domain through at now and,
// if so, until when.
func (r blockRule) allowedUntil(now time.Time) (time.Time, bool) {
	var until time.Time
	if blockSince := time.Unix(r.domain.Block_since, 0); blockSince.After(now) {
		until = blockSince
	}
	if r.dailyAllow != nil {
		if end, ok := r.dailyAllow.activeUntil(now); ok && end.After(until) {
			until = end
		}
	}
	return until, !until.IsZero()
}

// activeUntil reports whether now is inside the window and, if so, when the
// window ends. A window that starts late in the day can run past midnight,
// so yesterday's window is checked as well.
func (w *dailyWindow) activeUntil(now time.Time) (time.Time, bool) {
	local := now.In(w.location)
	year, month, day := local.Date()
	for _, offset := range []int{0, -1} {
		start := time.Date(year, month, day+offset, w.startHour, w.startMinute, 0, 0, w.location)
		end := start.Add(w.duration)
		if !now.Before(start) && now.Before(end) {
			return end, true
		}
	}
	return time.Time{}, false
}

func newBlockRule(domain BlockedDomain) (blockRule, error) {
	rule := blockRule{domain: domain}
	if domain.DailyAllow == nil {
		return rule, nil
	}
	window, err := parseDailyAllow(*domain.DailyAllow)
	if err != nil {
		return blockRule{}, err
	}
	rule.dailyAllow = window
	return rule, nil
}

func parseDailyAllow(allow DailyAllow) (*dailyWindow, error) {
	start, err := time.Parse("15:04", allow.Start)
	if err != nil {
		return nil, fmt.Errorf("daily_allow start must be HH:MM, got %q", allow.Start)
	}
	if allow.DurationMinutes < 1 || allow.DurationMinutes > maxDailyAllowMinutes {
		return nil, fmt.Errorf("daily_allow duration_minutes must be between 1 and %d", maxDailyAllowMinutes)
	}
	if allow.TimeZone == "" || allow.TimeZone == "Local" {
		return nil, fmt.Errorf("daily_allow time_zone must be an IANA time zone such as Europe/Berlin")
	}
	location, err := time.LoadLocation(allow.TimeZone)
	if err != nil {
		return nil, fmt.Errorf("unknown daily_allow time_zone %q", allow.TimeZone)
	}
	return &dailyWindow{
		startHour:   start.Hour(),
		startMinute: start.Minute(),
		duration:    time.Duration(allow.DurationMinutes) * time.Minute,
		location:    location,
	}, nil
}

func (p *DomainPolicy) Snapshot() policyDocument {
	p.mu.RLock()
	defer p.mu.RUnlock()

	domains := make([]BlockedDomain, 0, len(p.blocked))
	for _, rule := range p.blocked {
		domains = append(domains, rule.domain)
	}
	sort.Slice(domains, func(i, j int) bool { return domains[i].Domain < domains[j].Domain })
	return policyDocument{Revision: p.revision, BlockedDomains: domains}
}

type InvalidDomain struct {
	Err error
}

func (e *InvalidDomain) Error() string {
	return e.Err.Error()
}

func (e *InvalidDomain) Unwrap() error {
	return e.Err
}

var errDbOperation = fmt.Errorf("Failed to perform db operation")

func parseTimestamps(domains []BlockedDomain) error {
	for _, domain := range domains {
		t := time.Unix(domain.Block_since, 0)
		delta := time.Since(t)

		if delta < time.Hour*24*-1 {
			return fmt.Errorf("Maximum future domain block is 24 hours")
		}
	}
	return nil
}

func (p *DomainPolicy) Replace(domains []BlockedDomain, expectedRevision uint64) (policyDocument, error) {
	normalized, err := normalizedDomains(domains)
	if err != nil {
		return policyDocument{}, &InvalidDomain{err}
	}
	err = parseTimestamps(domains)
	if err != nil {
		return policyDocument{}, &InvalidDomain{err}
	}
	rules := make(map[string]blockRule, len(normalized))
	for _, domain := range normalized {
		rule, err := newBlockRule(domain)
		if err != nil {
			return policyDocument{}, &InvalidDomain{fmt.Errorf("%s: %w", domain.Domain, err)}
		}
		rules[domain.Domain] = rule
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	if p.revision != expectedRevision {
		return policyDocument{}, errPolicyRevisionConflict
	}

	tx, err := p.db.BeginTx(context.Background(), nil)
	if err != nil {
		return policyDocument{}, errDbOperation
	}
	defer tx.Rollback()

	next := policyDocument{Revision: p.revision + 1, BlockedDomains: normalized}
	_, err = tx.Exec("insert into policies default values;")
	if err != nil {
		return policyDocument{}, errDbOperation
	}

	for _, domain := range normalized {
		var allowStart, allowTimeZone, allowDuration any
		if domain.DailyAllow != nil {
			allowStart = domain.DailyAllow.Start
			allowDuration = domain.DailyAllow.DurationMinutes
			allowTimeZone = domain.DailyAllow.TimeZone
		}
		_, err := tx.Exec("insert into blocked_domains (domain, block_since, policy, allow_start, allow_duration_minutes, allow_time_zone) values (?, ?, ?, ?, ?, ?);",
			domain.Domain, domain.Block_since, next.Revision, allowStart, allowDuration, allowTimeZone)

		if err != nil {
			return policyDocument{}, errDbOperation
		}
	}

	err = tx.Commit()
	if err != nil {
		return policyDocument{}, errDbOperation
	}

	p.blocked = rules
	p.revision = next.Revision

	return next, nil
}

func normalizeDomain(domain string) (string, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if _, ok := dns.IsDomainName(domain); !ok {
		return "", fmt.Errorf("invalid domain %q", domain)
	}
	return domain, nil
}

func normalizedDomains(domains []BlockedDomain) ([]BlockedDomain, error) {
	seen := make(map[string]struct{}, len(domains))
	normalized := make([]BlockedDomain, len(domains))
	for i, domain := range domains {
		domain_str, err := normalizeDomain(domain.Domain)
		if err != nil {
			return nil, err
		}
		if _, exists := seen[domain_str]; exists {
			return nil, fmt.Errorf("duplicate domain %q", domain_str)
		}
		seen[domain_str] = struct{}{}
		normalized[i] = domain
		normalized[i].Domain = domain_str
	}
	sort.Slice(normalized, func(i, j int) bool { return normalized[i].Domain < normalized[j].Domain })
	return normalized, nil
}

type BlockedDomain struct {
	Domain      string      `json:"domain"`
	Block_since int64       `json:"block_since"`
	DailyAllow  *DailyAllow `json:"daily_allow,omitempty"`
}

// DailyAllow lets a blocked domain through every day from Start, local time
// in TimeZone, for DurationMinutes. A window may run past midnight.
type DailyAllow struct {
	Start           string `json:"start"`
	DurationMinutes int    `json:"duration_minutes"`
	TimeZone        string `json:"time_zone"`
}

func newPolicyHandler(policy *DomainPolicy, token string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(policyAPIPath, func(w http.ResponseWriter, req *http.Request) {
		authorization := req.Header.Get("Authorization")
		providedToken, found := strings.CutPrefix(authorization, "Bearer ")
		if !found || providedToken == "" || subtle.ConstantTimeCompare([]byte(providedToken), []byte(token)) != 1 {
			writePolicyError(w, http.StatusUnauthorized, "unauthorized")
			return
		}

		switch req.Method {
		case http.MethodGet:
			writePolicyJSON(w, http.StatusOK, policy.Snapshot())
		case http.MethodPut:
			req.Body = http.MaxBytesReader(w, req.Body, 1<<20)
			decoder := json.NewDecoder(req.Body)
			decoder.DisallowUnknownFields()
			var update struct {
				Revision       *uint64         `json:"revision"`
				BlockedDomains []BlockedDomain `json:"blocked_domains"`
			}
			if err := decoder.Decode(&update); err != nil {
				writePolicyError(w, http.StatusBadRequest, "invalid JSON body")
				return
			}
			if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
				writePolicyError(w, http.StatusBadRequest, "body must contain one JSON object")
				return
			}
			if update.Revision == nil {
				writePolicyError(w, http.StatusBadRequest, "revision is required")
				return
			}
			if update.BlockedDomains == nil {
				writePolicyError(w, http.StatusBadRequest, "blocked domains is required")
				return
			}
			document, err := policy.Replace(update.BlockedDomains, *update.Revision)
			if errors.Is(err, errPolicyRevisionConflict) {
				writePolicyError(w, http.StatusConflict, err.Error())
				return
			}
			var inErr *InvalidDomain
			if errors.As(err, &inErr) {
				writePolicyError(w, http.StatusBadRequest, inErr.Error())
				return
			}
			if err != nil {
				writePolicyError(w, http.StatusInternalServerError, "failed to save policies")
				return
			}
			writePolicyJSON(w, http.StatusOK, document)
		default:
			w.Header().Set("Allow", http.MethodGet+", "+http.MethodPut)
			writePolicyError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
	})
	return mux
}

func newPolicyServer(address string, policy *DomainPolicy, token string) *http.Server {
	return &http.Server{
		Addr:              address,
		Handler:           newPolicyHandler(policy, token),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
}

func writePolicyJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writePolicyError(w http.ResponseWriter, status int, message string) {
	writePolicyJSON(w, status, struct {
		Error string `json:"error"`
	}{Error: message})
}
