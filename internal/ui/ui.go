package ui

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ANSI colors / styles. Disabled automatically when output is not a TTY.
var (
	enabled = true
	mu      sync.Mutex
)

const (
	reset   = "\033[0m"
	bold    = "\033[1m"
	dim     = "\033[2m"
	italic  = "\033[3m"
	red     = "\033[38;5;203m"
	green   = "\033[38;5;84m"
	yellow  = "\033[38;5;221m"
	blue    = "\033[38;5;75m"
	magenta = "\033[38;5;213m"
	cyan    = "\033[38;5;87m"
	gray    = "\033[38;5;245m"
	orange  = "\033[38;5;215m"
	purple  = "\033[38;5;141m"
)

func init() {
	if fi, err := os.Stdout.Stat(); err == nil {
		if fi.Mode()&os.ModeCharDevice == 0 {
			enabled = false
		}
	}
	if os.Getenv("NO_COLOR") != "" {
		enabled = false
	}
}

func paint(c, s string) string {
	if !enabled {
		return s
	}
	return c + s + reset
}

// Banner prints the tool header.
func Banner(domain, mode string, threads int) {
	art := []string{
		`     _            _                       _         `,
		`  __| |_   _  ___| | ___   _      ___ _   _| |__  ___ `,
		` / _` + "`" + ` | | | |/ __| |/ / | | |____/ __| | | | '_ \/ __|`,
		`| (_| | |_| | (__|   <| |_| |____\__ \ |_| | |_) \__ \`,
		` \__,_|\__,_|\___|_|\_\\__, |    |___/\__,_|_.__/|___/`,
		`                       |___/                          `,
	}
	mu.Lock()
	defer mu.Unlock()
	fmt.Println()
	for _, l := range art {
		fmt.Println(paint(magenta+bold, l))
	}
	fmt.Println(paint(gray, "        fast subdomain enumeration · passive + active · takeover"))
	fmt.Println()
	fmt.Printf("  %s %s\n", paint(purple+bold, "target  "), paint(cyan+bold, domain))
	fmt.Printf("  %s %s\n", paint(purple+bold, "mode    "), paint(yellow, mode))
	fmt.Printf("  %s %s\n", paint(purple+bold, "threads "), paint(yellow, fmt.Sprint(threads)))
	fmt.Printf("  %s %s\n", paint(purple+bold, "started "), paint(gray, time.Now().Format("2006-01-02 15:04:05")))
	fmt.Println()
}

// Phase prints a section header.
func Phase(icon, title string) {
	mu.Lock()
	defer mu.Unlock()
	bar := paint(purple, "━━━")
	fmt.Printf("\n%s %s %s\n", bar, paint(bold+cyan, icon+"  "+strings.ToUpper(title)), bar)
}

// Step prints an in-progress line under a phase.
func Step(format string, a ...any) {
	mu.Lock()
	defer mu.Unlock()
	fmt.Printf("  %s %s\n", paint(blue, "›"), fmt.Sprintf(format, a...))
}

// Found prints a freshly discovered host (used for live streaming).
func Found(host, tag string) {
	mu.Lock()
	defer mu.Unlock()
	fmt.Printf("  %s %s %s\n", paint(green, "+"), host, paint(gray, "["+tag+"]"))
}

// OKf / Warnf / Errf / Infof are leveled log helpers.
func OKf(format string, a ...any) {
	logf(paint(green, "✓"), format, a...)
}
func Warnf(format string, a ...any) {
	logf(paint(yellow, "!"), format, a...)
}
func Errf(format string, a ...any) {
	logf(paint(red, "✗"), format, a...)
}
func Infof(format string, a ...any) {
	logf(paint(blue, "•"), format, a...)
}
func Dimf(format string, a ...any) {
	mu.Lock()
	defer mu.Unlock()
	fmt.Printf("    %s\n", paint(dim, fmt.Sprintf(format, a...)))
}

func logf(icon, format string, a ...any) {
	mu.Lock()
	defer mu.Unlock()
	fmt.Printf("  %s %s\n", icon, fmt.Sprintf(format, a...))
}

// Live prints an alive HTTP host with status coloring.
func Live(scheme, host string, status int, title, extra string) {
	mu.Lock()
	defer mu.Unlock()
	var sc string
	switch {
	case status >= 200 && status < 300:
		sc = paint(green, fmt.Sprintf("%d", status))
	case status >= 300 && status < 400:
		sc = paint(cyan, fmt.Sprintf("%d", status))
	case status >= 400 && status < 500:
		sc = paint(yellow, fmt.Sprintf("%d", status))
	default:
		sc = paint(red, fmt.Sprintf("%d", status))
	}
	url := fmt.Sprintf("%s://%s", scheme, host)
	line := fmt.Sprintf("  %s %-45s %s", paint(green, "●"), url, sc)
	if title != "" {
		line += "  " + paint(gray, truncate(title, 45))
	}
	if extra != "" {
		line += "  " + paint(dim, extra)
	}
	fmt.Println(line)
}

// Takeover prints a vulnerable host loudly.
func Takeover(host, service, cname string) {
	mu.Lock()
	defer mu.Unlock()
	fmt.Printf("  %s %s  %s  %s\n",
		paint(red+bold, "⚠ VULNERABLE"),
		paint(bold, host),
		paint(orange, "→ "+service),
		paint(gray, "cname: "+cname))
}

// Counter reports progress without repainting the terminal, preserving scrollback.
type Counter struct {
	label        string
	total        int64
	done         int64
	hits         int64
	reportMu     sync.Mutex
	reportBucket int64
	finish       sync.Once
}

func NewCounter(label string, total int) *Counter {
	c := &Counter{label: label, total: int64(total)}
	if !enabled {
		return c
	}
	mu.Lock()
	fmt.Printf("  %s %s  %s\n",
		paint(cyan, "•"),
		c.label,
		paint(gray, fmt.Sprintf("0/%d", c.total)))
	mu.Unlock()
	return c
}

func (c *Counter) Inc() {
	done := atomic.AddInt64(&c.done, 1)
	if !enabled || c.total < 10 || done >= c.total {
		return
	}

	bucket := done * 10 / c.total
	if bucket == 0 {
		return
	}
	c.reportMu.Lock()
	defer c.reportMu.Unlock()
	if bucket <= c.reportBucket {
		return
	}
	c.reportBucket = bucket
	c.printProgress(done, false)
}

func (c *Counter) Hit() { atomic.AddInt64(&c.hits, 1) }

func (c *Counter) Done() {
	c.finish.Do(func() {
		if enabled {
			c.printProgress(atomic.LoadInt64(&c.done), true)
		}
	})
}

func (c *Counter) printProgress(done int64, complete bool) {
	icon := paint(cyan, "•")
	if complete {
		icon = paint(green, "✓")
	}
	hits := atomic.LoadInt64(&c.hits)

	mu.Lock()
	fmt.Printf("  %s %s  %s  %s\n",
		icon,
		c.label,
		paint(gray, fmt.Sprintf("%d/%d", done, c.total)),
		paint(green, fmt.Sprintf("%d hits", hits)))
	mu.Unlock()
}

// Summary prints the final dashboard.
func Summary(total, resolved, alive, vuln int, sources map[string]int, elapsed time.Duration, outFile string) {
	mu.Lock()
	defer mu.Unlock()
	line := paint(purple, strings.Repeat("─", 54))
	fmt.Printf("\n%s\n", line)
	fmt.Println(paint(bold+magenta, "  SCAN SUMMARY"))
	fmt.Printf("%s\n", line)
	fmt.Printf("  %s  %s\n", paint(gray, "unique subdomains "), paint(bold+cyan, fmt.Sprint(total)))
	fmt.Printf("  %s  %s\n", paint(gray, "resolved (DNS)    "), paint(bold+green, fmt.Sprint(resolved)))
	fmt.Printf("  %s  %s\n", paint(gray, "alive (HTTP)      "), paint(bold+green, fmt.Sprint(alive)))
	vc := green
	if vuln > 0 {
		vc = red
	}
	fmt.Printf("  %s  %s\n", paint(gray, "takeover risks    "), paint(bold+vc, fmt.Sprint(vuln)))
	if len(sources) > 0 {
		fmt.Printf("%s\n", line)
		fmt.Println(paint(gray, "  contribution by source"))
		for _, kv := range sortByVal(sources) {
			bar := strings.Repeat("█", barLen(kv.v, maxVal(sources)))
			fmt.Printf("  %-16s %s %s\n", paint(blue, kv.k), paint(purple, bar), paint(gray, fmt.Sprint(kv.v)))
		}
	}
	fmt.Printf("%s\n", line)
	fmt.Printf("  %s  %s\n", paint(gray, "elapsed           "), paint(yellow, elapsed.Round(time.Millisecond).String()))
	if outFile != "" {
		fmt.Printf("  %s  %s\n", paint(gray, "saved to          "), paint(cyan, outFile))
	}
	fmt.Printf("%s\n\n", line)
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\r", "")
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}

type kv struct {
	k string
	v int
}

func sortByVal(m map[string]int) []kv {
	out := make([]kv, 0, len(m))
	for k, v := range m {
		out = append(out, kv{k, v})
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].v > out[i].v {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}

func maxVal(m map[string]int) int {
	max := 1
	for _, v := range m {
		if v > max {
			max = v
		}
	}
	return max
}

func barLen(v, max int) int {
	if max == 0 {
		return 0
	}
	n := v * 24 / max
	if n < 1 && v > 0 {
		n = 1
	}
	return n
}
