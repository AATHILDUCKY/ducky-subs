package runner

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"strings"
	"time"

	"ducky-subs/internal/model"
	"ducky-subs/internal/ui"
)

// runSubjack shells out to subjack (if installed) over the full host list as a
// second-opinion takeover check, merging any extra findings into vuln.
func runSubjack(ctx context.Context, res *model.Result, vuln *[]*model.Subdomain) {
	bin, err := exec.LookPath("subjack")
	if err != nil {
		return
	}
	ui.Step("running subjack for a second-opinion takeover scan")

	tmp, err := os.CreateTemp("", "ducky-subs-*.txt")
	if err != nil {
		return
	}
	defer os.Remove(tmp.Name())
	for _, n := range res.Names() {
		tmp.WriteString(n + "\n")
	}
	tmp.Close()

	cctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, "-w", tmp.Name(), "-ssl", "-timeout", "10", "-t", "50")
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	_ = cmd.Run()

	known := map[string]bool{}
	for _, sd := range *vuln {
		known[sd.Name] = true
	}
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		line := sc.Text()
		// subjack prints lines like: [Vulnerable] host  CNAME...
		if !strings.Contains(strings.ToLower(line), "vulnerable") {
			continue
		}
		for _, tok := range strings.Fields(line) {
			host := model.Normalize(tok)
			if host == "" || !res.InScope(host) || known[host] {
				continue
			}
			known[host] = true
			res.Update(host, func(x *model.Subdomain) {
				x.Vulnerable = true
				if x.TakeoverBy == "" {
					x.TakeoverBy = "subjack"
				}
			})
			for _, sd := range res.All() {
				if sd.Name == host {
					ui.Takeover(host, sd.TakeoverBy, sd.CNAME)
					*vuln = append(*vuln, sd)
					break
				}
			}
		}
	}
}
