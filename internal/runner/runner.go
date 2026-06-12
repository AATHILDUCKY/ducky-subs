package runner

import (
	"context"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"ducky-subs/internal/active"
	"ducky-subs/internal/crawl"
	"ducky-subs/internal/model"
	"ducky-subs/internal/probe"
	"ducky-subs/internal/sources"
	"ducky-subs/internal/takeover"
	"ducky-subs/internal/ui"
)

// Config holds the resolved CLI options.
type Config struct {
	Domain    string
	Mode      model.Mode
	Wordlist  string
	Threads   int
	Timeout   time.Duration
	Jitter    time.Duration
	Depth     int
	MaxPages  int
	OutFile   string
	NoCrawl   bool
	NoTakeover bool
	NoProbe   bool
}

// Run executes the full enumeration pipeline.
func Run(ctx context.Context, cfg Config) error {
	start := time.Now()
	res := model.NewResult(cfg.Domain)

	ui.Banner(cfg.Domain, cfg.Mode.String(), cfg.Threads)

	// ---- passive ----------------------------------------------------------
	if cfg.Mode == model.ModeBoth || cfg.Mode == model.ModePassive {
		ui.Phase("🛰", "passive enumeration")
		sources.RunPassive(ctx, res, cfg.Timeout)
		ui.Infof("passive total: %s unique hosts", bold(res.Len()))
	}

	// ---- active brute-force ----------------------------------------------
	if cfg.Mode == model.ModeBoth || cfg.Mode == model.ModeActive {
		ui.Phase("🔨", "active brute-force")
		eng := active.New(res, cfg.Threads, cfg.Timeout)
		eng.DetectWildcard(ctx)
		if err := eng.Bruteforce(ctx, cfg.Wordlist); err != nil {
			ui.Warnf("brute-force: %v", err)
		}
		ui.Infof("after brute-force: %s unique hosts", bold(res.Len()))

		// ---- recursive crawl/scrape -------------------------------------
		if !cfg.NoCrawl {
			ui.Phase("🕷", "recursive crawl & scrape")
			cr := crawl.New(res, cfg.Depth, cfg.MaxPages, cfg.Timeout, cfg.Jitter)
			cr.Run(ctx)
			ui.Infof("after crawl: %s unique hosts", bold(res.Len()))
		}
	}

	// ---- DNS resolution of everything ------------------------------------
	ui.Phase("🧭", "dns resolution")
	eng := active.New(res, cfg.Threads, cfg.Timeout)
	if cfg.Mode != model.ModePassive {
		eng.DetectWildcard(ctx)
	}
	eng.ResolveAll(ctx)
	resolved := countResolved(res)
	ui.Infof("resolved %s / %s hosts", bold(resolved), bold(res.Len()))

	// ---- HTTP probing -----------------------------------------------------
	alive := 0
	if cfg.Mode != model.ModePassive && !cfg.NoProbe {
		ui.Phase("📡", "http probing (live hosts)")
		pr := probe.New(res, cfg.Threads, cfg.Timeout, cfg.Jitter)
		alive = pr.Run(ctx)
	}

	// ---- takeover ---------------------------------------------------------
	var vuln []*model.Subdomain
	if cfg.Mode != model.ModePassive && !cfg.NoTakeover {
		ui.Phase("⚠", "subdomain takeover analysis")
		sc := takeover.New(res, cfg.Threads, cfg.Timeout)
		vuln = sc.Run(ctx)
		// Augment with subjack if available, for a second opinion.
		runSubjack(ctx, res, &vuln)
		if len(vuln) == 0 {
			ui.OKf("no takeover-vulnerable hosts detected")
		}
	}

	// ---- final listing ----------------------------------------------------
	printFinalList(res)
	if len(vuln) > 0 {
		printTakeovers(vuln)
	}

	if cfg.OutFile != "" {
		if err := writeOutputs(cfg.OutFile, res, vuln); err != nil {
			ui.Errf("write output: %v", err)
		}
	}

	ui.Summary(res.Len(), resolved, alive, len(vuln), res.SourceCounts(), time.Since(start), cfg.OutFile)
	return nil
}

func countResolved(res *model.Result) int {
	n := 0
	for _, sd := range res.All() {
		if sd.Resolved {
			n++
		}
	}
	return n
}

func printFinalList(res *model.Result) {
	ui.Phase("📋", "final subdomains (deduplicated)")
	all := res.All()
	for _, sd := range all {
		tag := ""
		switch {
		case sd.Vulnerable:
			tag = "TAKEOVER:" + sd.TakeoverBy
		case sd.Alive:
			tag = fmt.Sprintf("%s %d", strings.ToUpper(sd.Scheme), sd.StatusCode)
		case sd.Resolved:
			tag = "resolved"
		default:
			tag = "unresolved"
		}
		fmt.Printf("  %-50s %s\n", sd.Name, dim(tag))
	}
	ui.Infof("%s unique subdomains total", bold(len(all)))
}

func printTakeovers(vuln []*model.Subdomain) {
	ui.Phase("🚨", "potential subdomain takeovers")
	for _, sd := range vuln {
		fmt.Printf("  %-45s → %-18s cname:%s\n", sd.Name, sd.TakeoverBy, sd.CNAME)
	}
}

func writeOutputs(base string, res *model.Result, vuln []*model.Subdomain) error {
	all := res.All()

	// plain list of all subdomains
	var sb strings.Builder
	for _, sd := range all {
		sb.WriteString(sd.Name + "\n")
	}
	if err := os.WriteFile(base, []byte(sb.String()), 0644); err != nil {
		return err
	}

	// live hosts only
	var live strings.Builder
	for _, sd := range all {
		if sd.Alive {
			live.WriteString(fmt.Sprintf("%s://%s\n", sd.Scheme, sd.Name))
		}
	}
	_ = os.WriteFile(base+".live.txt", []byte(live.String()), 0644)

	// takeovers
	if len(vuln) > 0 {
		var t strings.Builder
		for _, sd := range vuln {
			t.WriteString(fmt.Sprintf("%s\t%s\t%s\n", sd.Name, sd.TakeoverBy, sd.CNAME))
		}
		_ = os.WriteFile(base+".takeovers.txt", []byte(t.String()), 0644)
	}

	// csv with everything
	var csv strings.Builder
	csv.WriteString("subdomain,resolved,ips,cname,alive,scheme,status,server,vulnerable,takeover_service,sources\n")
	sorted := all
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, sd := range sorted {
		csv.WriteString(fmt.Sprintf("%s,%t,%s,%s,%t,%s,%d,%q,%t,%s,%s\n",
			sd.Name, sd.Resolved, strings.Join(sd.IPs, "|"), sd.CNAME,
			sd.Alive, sd.Scheme, sd.StatusCode, sd.Server, sd.Vulnerable, sd.TakeoverBy,
			strings.Join(sd.Sources, "|")))
	}
	_ = os.WriteFile(base+".csv", []byte(csv.String()), 0644)
	return nil
}

func bold(n int) string { return fmt.Sprintf("%d", n) }
func dim(s string) string { return s }
