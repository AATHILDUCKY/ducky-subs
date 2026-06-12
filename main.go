package main

import (
	"context"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"ducky-subs/internal/model"
	"ducky-subs/internal/runner"
)

const version = "1.0.0"

func main() {
	rand.Seed(time.Now().UnixNano())

	var (
		domain     = flag.String("d", "", "target apex domain to enumerate (required)")
		passive    = flag.Bool("passive", false, "passive sources only (no active traffic to target)")
		activeOnly = flag.Bool("active", false, "active only: brute-force + crawl + probe + takeover")
		wordlist   = flag.String("w", "", "wordlist for DNS brute-force (default: subdomain-wordlist.txt next to binary)")
		threads    = flag.Int("t", 200, "concurrent workers")
		timeout    = flag.Duration("timeout", 6*time.Second, "per-request timeout")
		jitter     = flag.Duration("jitter", 0, "max random delay added before active requests (anti-block)")
		depth      = flag.Int("depth", 2, "recursive crawl depth")
		maxPages   = flag.Int("max-pages", 300, "max pages to crawl")
		out        = flag.String("o", "", "output basename (writes .txt/.live.txt/.csv/.takeovers.txt)")
		noCrawl    = flag.Bool("no-crawl", false, "disable recursive web crawl/scrape")
		noTakeover = flag.Bool("no-takeover", false, "disable subdomain takeover analysis")
		noProbe    = flag.Bool("no-probe", false, "disable http probing")
		showVer    = flag.Bool("version", false, "print version and exit")
	)
	flag.Usage = usage
	flag.Parse()

	if *showVer {
		fmt.Printf("ducky-subs v%s\n", version)
		return
	}
	if *domain == "" {
		usage()
		os.Exit(1)
	}

	mode := model.ModeBoth
	switch {
	case *passive && *activeOnly:
		fmt.Fprintln(os.Stderr, "error: --passive and --active are mutually exclusive")
		os.Exit(1)
	case *passive:
		mode = model.ModePassive
	case *activeOnly:
		mode = model.ModeActive
	}

	wl := *wordlist
	if wl == "" {
		wl = defaultWordlist()
	}

	cfg := runner.Config{
		Domain:     *domain,
		Mode:       mode,
		Wordlist:   wl,
		Threads:    *threads,
		Timeout:    *timeout,
		Jitter:     *jitter,
		Depth:      *depth,
		MaxPages:   *maxPages,
		OutFile:    *out,
		NoCrawl:    *noCrawl,
		NoTakeover: *noTakeover,
		NoProbe:    *noProbe,
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
		<-ch
		fmt.Fprintln(os.Stderr, "\n[!] interrupt received, shutting down…")
		cancel()
	}()

	if err := runner.Run(ctx, cfg); err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

// defaultWordlist looks next to the executable, then the CWD.
func defaultWordlist() string {
	const name = "subdomain-wordlist.txt"
	if exe, err := os.Executable(); err == nil {
		p := filepath.Join(filepath.Dir(exe), name)
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return name
}

func usage() {
	fmt.Fprintf(os.Stderr, `ducky-subs v%s — fast subdomain enumeration (passive + active + takeover)

USAGE:
  ducky-subs -d <domain> [options]

EXAMPLES:
  ducky-subs -d authorized-domain.com               full scan (passive + active)
  ducky-subs -d authorized-domain.com --passive     passive OSINT only
  ducky-subs -d authorized-domain.com --active       active brute/crawl/probe only
  ducky-subs -d authorized-domain.com -o results     save results to files
  ducky-subs -d authorized-domain.com -t 400 --jitter 200ms

OPTIONS:
`, version)
	flag.PrintDefaults()
	fmt.Fprintln(os.Stderr, "\nOnly scan domains you are explicitly authorized to test.")
}
