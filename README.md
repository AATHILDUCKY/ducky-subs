# ducky-subs

Fast subdomain enumeration in Go — **passive + active**, recursive crawl/scrape,
HTTP probing, and **subdomain-takeover** detection, in a single static binary.

> ⚠️ Only scan domains you are explicitly authorized to test.

## Build

```bash
go build -o ducky-subs .
```

This produces a standalone binary. Keep `subdomain-wordlist.txt` next to it (it is
the default brute-force list, auto-discovered beside the binary or in the CWD).

## Usage

```bash
./ducky-subs -d authorized-domain.com               # full scan: passive + active
./ducky-subs -d authorized-domain.com --passive     # passive OSINT only
./ducky-subs -d authorized-domain.com --active       # active only (brute/crawl/probe/takeover)
./ducky-subs -d authorized-domain.com -o results     # also write results to files
./ducky-subs -d authorized-domain.com -t 400 --jitter 200ms
```

### Key flags

| flag | meaning | default |
|------|---------|---------|
| `-d` | target apex domain (required) | — |
| `--passive` | passive sources only (no traffic to target) | off |
| `--active` | active only: brute + crawl + probe + takeover | off |
| `-w` | brute-force wordlist | `subdomain-wordlist.txt` |
| `-t` | concurrent workers | `200` |
| `--timeout` | per-request timeout | `6s` |
| `--jitter` | random delay before active requests (anti-block) | `0` |
| `--depth` | recursive crawl depth | `2` |
| `--max-pages` | crawl page cap | `300` |
| `-o` | output basename (`.txt`/`.live.txt`/`.csv`/`.takeovers.txt`) | — |
| `--no-crawl` / `--no-takeover` / `--no-probe` | disable a phase | off |

## What it does

1. **Passive enumeration** — native OSINT sources, all queried concurrently:
   crt.sh, AlienVault OTX, HackerTarget, RapidDNS, Anubis (jldc.me), Wayback
   Machine, CertSpotter, ThreatCrowd. Plus any of these on your `PATH`:
   `subfinder`, `assetfinder`, `findomain`, `amass` (passive).
2. **Active brute-force** — concurrent DNS resolution of `wordlist × apex` with
   **wildcard-DNS detection & filtering** and rotating public resolvers.
3. **Recursive crawl & scrape** — fetches the site (and discovered hosts),
   follows in-scope links to `--depth`, and harvests subdomains from HTML, JS,
   JSON and link attributes.
4. **DNS resolution** — resolves every candidate (A/AAAA + CNAME), deduplicated.
5. **HTTP probing** — httpx-style live check over https→http, capturing status,
   title and `Server` header.
6. **Takeover analysis** — flags dangling-DNS takeovers by matching CNAME +
   unclaimed-resource fingerprints (GitHub Pages, S3, Heroku, CloudFront, Fastly,
   Shopify, Netlify, Azure, …). Runs `subjack` too if installed, for a second
   opinion.

The final list is deduplicated and sorted; takeover risks are called out separately.

## Anti-block mitigations

- Rotating pool of 10 realistic browser **User-Agents** (random per request).
- Rotating public **DNS resolvers** (Cloudflare/Google/Quad9/OpenDNS/…).
- Configurable **jitter** to desynchronise request bursts.
- Bounded concurrency, capped redirects, and lenient TLS for probing.

## Output files (`-o results`)

- `results` — every unique subdomain, one per line
- `results.live.txt` — live hosts as `scheme://host`
- `results.csv` — full table (ips, cname, status, server, takeover, sources)
- `results.takeovers.txt` — vulnerable hosts (`host  service  cname`)
