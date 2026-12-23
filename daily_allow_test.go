package main

import (
	"context"
	"database/sql"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func mustLocation(t *testing.T, name string) *time.Location {
	t.Helper()
	location, err := time.LoadLocation(name)
	if err != nil {
		t.Fatal(err)
	}
	return location
}

func TestDailyAllowWindow(t *testing.T) {
	berlin := mustLocation(t, "Europe/Berlin")
	at := func(day, hour, minute int) time.Time {
		return time.Date(2026, time.December, day, hour, minute, 0, 0, berlin)
	}

	policy := newTestDomainPolicy(t)
	_, err := policy.Replace([]BlockedDomain{{
		Domain:     "cinejoy.pk",
		DailyAllow: &DailyAllow{Start: "22:00", DurationMinutes: 120, TimeZone: "Europe/Berlin"},
	}}, 0)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name      string
		now       time.Time
		allowed   bool
		wantUntil time.Time
	}{
		{"before window", at(21, 21, 59), false, time.Time{}},
		{"window start", at(21, 22, 0), true, at(22, 0, 0)},
		{"inside window", at(21, 23, 30), true, at(22, 0, 0)},
		{"window end", at(22, 0, 0), false, time.Time{}},
		{"morning", at(22, 9, 0), false, time.Time{}},
		{"next evening", at(22, 22, 15), true, at(23, 0, 0)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, domain := range []string{"cinejoy.pk", "www.cinejoy.pk."} {
				allowed, until := policy.Check(domain, tc.now)
				if allowed != tc.allowed || !until.Equal(tc.wantUntil) {
					t.Fatalf("Check(%s, %s) = (%v, %s), want (%v, %s)", domain, tc.now, allowed, until, tc.allowed, tc.wantUntil)
				}
			}
		})
	}
}

func TestDailyAllowWindowAcrossMidnight(t *testing.T) {
	window, err := parseDailyAllow(DailyAllow{Start: "23:00", DurationMinutes: 120, TimeZone: "UTC"})
	if err != nil {
		t.Fatal(err)
	}
	at := func(day, hour, minute int) time.Time {
		return time.Date(2026, time.December, day, hour, minute, 0, 0, time.UTC)
	}
	for _, tc := range []struct {
		now    time.Time
		active bool
		end    time.Time
	}{
		{at(21, 22, 59), false, time.Time{}},
		{at(21, 23, 0), true, at(22, 1, 0)},
		{at(22, 0, 30), true, at(22, 1, 0)},
		{at(22, 1, 0), false, time.Time{}},
	} {
		end, active := window.activeUntil(tc.now)
		if active != tc.active || !end.Equal(tc.end) {
			t.Errorf("activeUntil(%s) = (%s, %v), want (%s, %v)", tc.now, end, active, tc.end, tc.active)
		}
	}
}

func TestDailyAllowUsesItsTimeZone(t *testing.T) {
	window, err := parseDailyAllow(DailyAllow{Start: "22:00", DurationMinutes: 120, TimeZone: "Asia/Karachi"})
	if err != nil {
		t.Fatal(err)
	}
	// 22:30 in Karachi (UTC+5) is 17:30 UTC.
	if _, active := window.activeUntil(time.Date(2026, time.December, 21, 17, 30, 0, 0, time.UTC)); !active {
		t.Fatal("window is not active at 22:30 Karachi time")
	}
	if _, active := window.activeUntil(time.Date(2026, time.December, 21, 22, 30, 0, 0, time.UTC)); active {
		t.Fatal("window is active at 22:30 UTC, which is 03:30 in Karachi")
	}
}

func TestDailyAllowAndTemporaryUnblockCombine(t *testing.T) {
	now := time.Date(2026, time.December, 21, 22, 30, 0, 0, time.UTC)
	rule, err := newBlockRule(BlockedDomain{
		Domain:      "example.com",
		Block_since: now.Add(3 * time.Hour).Unix(),
		DailyAllow:  &DailyAllow{Start: "22:00", DurationMinutes: 120, TimeZone: "UTC"},
	})
	if err != nil {
		t.Fatal(err)
	}
	until, ok := rule.allowedUntil(now)
	if !ok || !until.Equal(now.Add(3*time.Hour)) {
		t.Fatalf("allowedUntil = (%s, %v), want the later of the two allowances", until, ok)
	}
}

func TestDailyAllowValidation(t *testing.T) {
	for name, allow := range map[string]DailyAllow{
		"bad start":     {Start: "22", DurationMinutes: 120, TimeZone: "UTC"},
		"hour too big":  {Start: "24:00", DurationMinutes: 120, TimeZone: "UTC"},
		"zero duration": {Start: "22:00", DurationMinutes: 0, TimeZone: "UTC"},
		"full day":      {Start: "22:00", DurationMinutes: 24 * 60, TimeZone: "UTC"},
		"no zone":       {Start: "22:00", DurationMinutes: 120},
		"local zone":    {Start: "22:00", DurationMinutes: 120, TimeZone: "Local"},
		"unknown zone":  {Start: "22:00", DurationMinutes: 120, TimeZone: "Mars/Olympus"},
	} {
		t.Run(name, func(t *testing.T) {
			policy := newTestDomainPolicy(t)
			if _, err := policy.Replace([]BlockedDomain{{Domain: "example.com", DailyAllow: &allow}}, 0); err == nil {
				t.Fatal("invalid daily_allow was accepted")
			}
			if policy.Snapshot().Revision != 0 {
				t.Fatal("invalid daily_allow changed the policy")
			}
		})
	}
}

func TestDailyAllowPersistsAndRoundTripsThroughAPI(t *testing.T) {
	t.Chdir(t.TempDir())
	policy := openTestDomainPolicy(t)
	handler := newPolicyHandler(policy, "secret")

	body := `{"revision":0,"blocked_domains":[` +
		`{"domain":"cinejoy.pk","block_since":0,"daily_allow":{"start":"22:00","duration_minutes":120,"time_zone":"Europe/Berlin"}},` +
		`{"domain":"plain.example","block_since":0}]}`
	request := httptest.NewRequest(http.MethodPut, policyAPIPath, strings.NewReader(body))
	request.Header.Set("Authorization", "Bearer secret")
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("PUT status = %d, body %s", recorder.Code, recorder.Body)
	}
	if !strings.Contains(recorder.Body.String(), `"daily_allow":{"start":"22:00","duration_minutes":120,"time_zone":"Europe/Berlin"}`) {
		t.Fatalf("response does not echo daily_allow: %s", recorder.Body)
	}
	if strings.Count(recorder.Body.String(), "daily_allow") != 1 {
		t.Fatalf("domains without a window should omit daily_allow: %s", recorder.Body)
	}

	reloaded := openTestDomainPolicy(t)
	domains := reloaded.Snapshot().BlockedDomains
	if len(domains) != 2 || domains[0].DailyAllow == nil || *domains[0].DailyAllow != (DailyAllow{"22:00", 120, "Europe/Berlin"}) || domains[1].DailyAllow != nil {
		t.Fatalf("reloaded domains = %#v", domains)
	}
	at2230 := time.Date(2026, time.December, 21, 22, 30, 0, 0, mustLocation(t, "Europe/Berlin"))
	if allowed, _ := reloaded.Check("cinejoy.pk", at2230); !allowed {
		t.Fatal("reloaded window is not applied")
	}
}

func TestDailyAllowMigratesOldDatabase(t *testing.T) {
	t.Chdir(t.TempDir())
	conn, err := sql.Open("sqlite", "policy.db")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{
		"create table policies (id integer not null, primary key (id));",
		"create table blocked_domains (id integer not null, domain string not null, policy integer not null, block_since integer not null, foreign key (policy) references  policies(id), primary key (id), unique (policy, domain));",
		"insert into policies default values;",
		"insert into blocked_domains (domain, policy, block_since) values ('old.example', 1, 0);",
	} {
		if _, err := conn.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	conn.Close()

	policy := openTestDomainPolicy(t)
	if policy.IsAllowed("old.example") {
		t.Fatal("existing block was lost during migration")
	}
	if _, err := policy.Replace([]BlockedDomain{{
		Domain:     "old.example",
		DailyAllow: &DailyAllow{Start: "22:00", DurationMinutes: 120, TimeZone: "UTC"},
	}}, 1); err != nil {
		t.Fatal(err)
	}
	// Opening an already migrated database must not fail.
	if reloaded := openTestDomainPolicy(t); reloaded.Snapshot().BlockedDomains[0].DailyAllow == nil {
		t.Fatal("daily_allow was not saved after migration")
	}
}

func TestCapTTLCopiesRecords(t *testing.T) {
	original := &dns.A{Hdr: dns.RR_Header{Name: "a.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600}, A: net.ParseIP("192.0.2.1")}
	short := &dns.A{Hdr: dns.RR_Header{Name: "b.example.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.ParseIP("192.0.2.2")}
	shared := []dns.RR{original, short}

	capped := capTTL(shared, 120)
	if capped[0].Header().Ttl != 120 || capped[1].Header().Ttl != 30 {
		t.Fatalf("capped TTLs = %d, %d; want 120, 30", capped[0].Header().Ttl, capped[1].Header().Ttl)
	}
	if original.Hdr.Ttl != 3600 || shared[0] != original {
		t.Fatal("capTTL modified records shared with the cache")
	}
}

func TestClientTTL(t *testing.T) {
	now := time.Now()
	for _, test := range []struct {
		name  string
		until time.Time
		want  uint32
	}{
		{"not blocked", time.Time{}, maxClientTTL},
		{"allowance ends much later", now.Add(time.Hour), maxClientTTL},
		{"allowance ends soon", now.Add(9500 * time.Millisecond), 10},
		{"allowance ends now", now, 0},
		{"allowance already ended", now.Add(-2500 * time.Millisecond), 0},
	} {
		if got := clientTTL(test.until, now); got != test.want {
			t.Errorf("%s: clientTTL = %d, want %d", test.name, got, test.want)
		}
	}
}

func TestResolverCapsClientTTL(t *testing.T) {
	for _, test := range []struct {
		name             string
		blocked          []BlockedDomain
		wantMin, wantMax uint32
	}{
		{"not blocked", []BlockedDomain{}, maxClientTTL, maxClientTTL},
		{"temporary unblock", []BlockedDomain{{Domain: "cinejoy.pk", Block_since: time.Now().Unix() + 20}}, 10, 20},
	} {
		t.Run(test.name, func(t *testing.T) {
			policy := newTestDomainPolicy(t)
			if _, err := policy.Replace(test.blocked, 0); err != nil {
				t.Fatal(err)
			}
			resolver := NewResolver()
			resolver.DomainPolicy = policy

			request := new(dns.Msg)
			request.SetQuestion("cinejoy.pk.", dns.TypeA)
			resolver.Cache.PushAnswerMsg(request.Question[0].String(), answerWithTTL(request, 3600))

			writer := newRecordingUDPWriter()
			resolver.handleAll(writer, request)
			if writer.message == nil || writer.message.Rcode != dns.RcodeSuccess || len(writer.message.Answer) != 1 {
				t.Fatalf("unexpected response: %v", writer.message)
			}
			if ttl := writer.message.Answer[0].Header().Ttl; ttl < test.wantMin || ttl > test.wantMax {
				t.Fatalf("answer TTL = %d, want %d to %d", ttl, test.wantMin, test.wantMax)
			}

			cached, ok := resolver.Cache.GetAnswer(request)
			if !ok || cached.Answer[0].Header().Ttl < 3500 {
				t.Fatalf("server cache lost the original TTL: %v", cached)
			}
		})
	}
}

func TestResolverRechecksPolicyAfterRecursion(t *testing.T) {
	policy := newTestDomainPolicy(t)
	resolver := NewResolver()
	resolver.History = NewRequestHistory(10)
	resolver.DomainPolicy = policy

	request := new(dns.Msg)
	request.SetQuestion("cinejoy.pk.", dns.TypeA)
	var block sync.Once
	resolver.queryFn = func(context.Context, dns.Question, string) (*dns.Msg, error) {
		// The domain gets blocked while its lookup is in progress.
		block.Do(func() {
			if _, err := policy.Replace([]BlockedDomain{{Domain: "cinejoy.pk"}}, 0); err != nil {
				t.Error(err)
			}
		})
		return answerWithTTL(request, 3600), nil
	}

	writer := newRecordingUDPWriter()
	resolver.handleAll(writer, request)
	if writer.message == nil || writer.message.Rcode != dns.RcodeNameError || len(writer.message.Answer) != 0 {
		t.Fatalf("response = %v, want NXDOMAIN without answers", writer.message)
	}
	if len(writer.message.Ns) != 1 || writer.message.Ns[0].Header().Ttl != blockedResponseTTL {
		t.Fatalf("authority = %v, want one SOA with TTL %d", writer.message.Ns, blockedResponseTTL)
	}
	for _, event := range resolver.History.Snapshot() {
		if event.Direction == "client" && event.Result != "NXDOMAIN" {
			t.Fatalf("recorded result = %s, want NXDOMAIN", event.Result)
		}
	}
}

func answerWithTTL(request *dns.Msg, ttl uint32) *dns.Msg {
	msg := new(dns.Msg)
	msg.SetReply(request)
	msg.Authoritative = true
	msg.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: request.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   net.ParseIP("192.0.2.1"),
	}}
	return msg
}

func newRecordingUDPWriter() *recordingDNSWriter {
	return &recordingDNSWriter{
		local:  &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 5356},
		remote: &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 12345},
	}
}
