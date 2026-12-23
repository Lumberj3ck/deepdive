# Deep Dive

Deep Dive is a self-hosted DNS server and Android app for blocking distracting
apps and websites on all your devices at once. You choose the domains, and every
device that uses the server stops resolving them. To unblock one in the app, you
first have to finish a deliberately tedious challenge.

- **Its own recursive resolver:** queries start at the DNS root servers, with no upstream resolver such as 8.8.8.8.
- **One policy for every device:** blocking a domain also blocks its subdomains.
- **Unblocking that ends by itself:** allow a domain for a few minutes, or at the same time every day.
- **Encrypted DNS:** DNS over TLS (DoT) and DNS over HTTPS (DoH), plus plain UDP.

<p align="center">
  <img src="docs/images/app-policies.png" width="24%" alt="List of blocked domains, one temporarily unblocked and one with a daily window">
  <img src="docs/images/app-challenge.png" width="24%" alt="Challenge that asks for the domain in reverse order">
  <img src="docs/images/app-unblock-options.png" width="24%" alt="Options after a challenge: 2 minutes, 3 minutes, every day, or permanently">
  <img src="docs/images/app-daily-window.png" width="24%" alt="Time picker for a daily window">
</p>
<p align="center"><em>Blocked domains, an unblocking challenge, the unblock options and the daily window (example data)</em></p>

## How it works

![Architecture: the device sends DNS queries to the server, which checks the policy, then the cache, then resolves recursively](docs/images/architecture.png)

1. A device sends its DNS query to the server.
2. The server checks the policy. A blocked domain gets `NXDOMAIN`, with no upstream lookup.
3. An allowed domain is answered from the cache, or resolved from the root servers down.

The Android app manages the policy over HTTPS. Policies are stored in SQLite, so
they survive restarts. Each update must name the revision it is based on, and the
server rejects outdated ones, so two clients can't silently overwrite each other.

## Quick start

You need Go 1.25.5 or newer.

```sh
go build -o deepdive .
./deepdive -policy-token change-me
```

This serves DNS over UDP on `127.0.0.1:5356` and the policy API on
`127.0.0.1:8081`. Without a TLS certificate, DoT and DoH stay off. The policy
database, `policy.db`, is created in the current directory.

Block a domain, then look it up:

```sh
curl -X PUT http://127.0.0.1:8081/api/v1/policies/domains \
  -H 'Authorization: Bearer change-me' \
  -d '{"revision": 0, "blocked_domains": [{"domain": "example.com"}]}'

dig @127.0.0.1 -p 5356 www.example.com   # status: NXDOMAIN
```

## Running it for your devices

You need a server with a domain name and a certificate from a public authority
such as Let's Encrypt.

```sh
./deepdive \
  -bind :853 \
  -tls-bind :443 -policy-bind :443 \
  -cert fullchain.pem -privkey privkey.pem \
  -policy-token "$POLICY_TOKEN"
```

| Port | Serves |
|---|---|
| 853/tcp | DoT, used by Android Private DNS |
| 853/udp | Plain, unencrypted DNS; block it in your firewall if you don't need it |
| 443/tcp | DoT, DoH at `/dns-query` and the policy API |

- **Android:** enter your server's domain name in the Private DNS setting.
- **Other devices:** use any client that supports DoT, or DoH over HTTP/1.1. The server doesn't support HTTP/2, which some DoH clients require.

> [!WARNING]
> The policy API uses HTTPS only when `-policy-bind` ends in `:443` or matches
> `-tls-bind`. On any other address it is plain HTTP, so keep it on localhost.

<details>
<summary>All server flags</summary>

| Flag | Default | Purpose |
|---|---|---|
| `-bind` | `127.0.0.1:5356` | Address for DNS over UDP and, with a certificate, DoT |
| `-tls-bind` | off | Shared TLS address for DoT, DoH and optionally the policy API |
| `-cert`, `-privkey` | `/etc/fullchain.pem`, `/etc/privkey.pem` | TLS certificate chain and private key |
| `-clientCa` | off | Require client certificates signed by this CA for DoT and DoH |
| `-policy-token` | off | Policy API token; the API is disabled without it |
| `-policy-bind` | `127.0.0.1:8081` | Policy API address |
| `-admin-password` | off | Password for the recent-requests page; disabled without it |
| `-admin-user`, `-admin-bind` | `admin`, `127.0.0.1:8080` | Username and address for that page |
| `-metrics-bind` | off | Address for Prometheus metrics at `/metrics` |
| `-root-server` | public roots | IPv4 address of a custom root server, for isolated tests |

</details>

## Android app

The app needs Android 8.0 or newer. With the Android SDK installed:

```sh
cd android
./gradlew assembleDebug
adb install app/build/outputs/apk/debug/app-debug.apk
```

Enter your server's address and policy token in the app. The server must use HTTPS
with a publicly trusted certificate.

Each unblock request gets one of five challenges at random: a timed reading, a
transcription, typing the domain repeatedly, typing it in reverse, or sorting
records alphabetically. Debug builds include a button that skips the challenge.

## Policy API

`GET` and `PUT /api/v1/policies/domains`, with an `Authorization: Bearer <token>`
header. `PUT` replaces the whole list:

```json
{
  "revision": 4,
  "blocked_domains": [
    { "domain": "x.com" },
    { "domain": "reddit.com", "block_since": 1798000000 },
    {
      "domain": "youtube.com",
      "daily_allow": { "start": "20:00", "duration_minutes": 60, "time_zone": "Europe/Berlin" }
    }
  ]
}
```

- `revision` is the one you last read. If it is outdated, the server returns `409`.
- `block_since` is a Unix time, at most 24 hours ahead. The domain resolves until then.
- `daily_allow` lets the domain through every day during that window.

## Evaluation

These results come from the thesis evaluation in September 2026.

**Load:** one CPU core, 512 MB of RAM and 200 concurrent workers, on an isolated
network with its own root and authoritative servers. The CPU was the limit in both runs.

![Requests per second: 1,870 on average for unique queries and 2,560 for mixed queries](docs/images/stress-test.png)

| Run | Length | Queries | Average rate | From cache |
|---|---|---|---|---|
| Unique | 24 min | 2.7 million | 1,870 req/s | 0% |
| Mixed | 29 min | 4.5 million | 2,560 req/s | 33% |

**Correctness:** 290 of 300 answers (A, AAAA and MX for 100 domains) matched
[Unbound](https://nlnetlabs.nl/projects/unbound/). The other 10 had the same response
code but different records, consistent with DNS load balancing.

To run the same kinds of test against your own server:

```sh
go test .
go run ./cmd/client.go -req 10000 -work 50        # needs a test root server, see below
go run ./cmd/client_compat -reference 127.0.0.1:53  # compare with another resolver
```

The load client queries made-up `.test` domains. Run it only against a server started
with `-root-server` pointing at your own test root, so the load doesn't reach public
DNS servers.

## Limitations

- **No DNSSEC validation.** Queries from the server to authoritative servers are also unencrypted.
- **Blocking can be bypassed.** VPNs and apps that use their own DNS avoid the server, and anyone with the policy token can skip the challenges by calling the API.
- **Changes can take a moment.** Devices may keep an answer for up to 30 seconds after you block a domain, or 5 seconds after you unblock it. Browsers can cache longer, and connections that are already open keep working.
- **Public Wi-Fi login pages may not load** while Android Private DNS is on. Turn it off to sign in, then back on.

## Background

Deep Dive was built by Alan Yuldashev as a bachelor thesis in Software Engineering at
Gisma University of Applied Sciences: *Deep Dive: DNS-based application blocking across
multiple devices* (2026).

## License

[MIT](LICENSE)
