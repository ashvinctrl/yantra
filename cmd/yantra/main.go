// Command yantra finds persistence on Linux hosts and mounted images.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/ashvinctrl/yantra/internal/checks"
	"github.com/ashvinctrl/yantra/internal/fsroot"
	"github.com/ashvinctrl/yantra/internal/model"
	"github.com/ashvinctrl/yantra/internal/output"
)

var version = "dev"

const usage = `yantra finds the places an attacker can make code run again on a Linux
system: cron and systemd, shell and program startup files, SSH, PAM, NSS,
the dynamic linker, kernel helpers and modules, event hooks, daemons that
run commands, D-Bus and polkit, package-manager hooks, replaced system
programs, setuid files, containers, web shells and more. It reads only; it
never changes the system.

Usage:
  yantra [scan] [flags]            scan and print a report
  yantra diff BASELINE.json [flags] scan and show what changed since BASELINE
  yantra diff OLD.json NEW.json    compare two saved reports
  yantra checks                    list the checks
  yantra version

Scan flags:
  --root DIR           scan a mounted image or extracted filesystem instead of /
  --format text|json   output format (default text)
  -o FILE              write the report to FILE instead of stdout
  --min-severity SEV   hide entries below SEV: info, low, medium, high, critical
                       (default low for text, info for json)
  --only LIST          run only these checks (comma-separated)
  --skip LIST          skip these checks (comma-separated)
  --fast               skip the slower checks that hash or read many files
                       (binaries, privfiles, webshell)
  --fail-on SEV        exit 1 if any entry is at or above SEV (default: never)
  -v, --verbose        show file metadata, hashes and package status
  --no-color           disable color (also honours NO_COLOR)

Exit status: 0 ok, 1 findings at or above --fail-on (or any change in diff
with --fail-on), 2 usage or runtime error.

Save a baseline on a known-good host with --format json -o baseline.json and
later run "yantra diff baseline.json" to see every new or changed entry.
`

type opts struct {
	root, format, out, only, skip string
	minSev, failOn                string
	verbose, noColor, fast        bool
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	cmd := "scan"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		cmd, args = args[0], args[1:]
	}
	switch cmd {
	case "scan":
		return scanCmd(args, stdout, stderr)
	case "diff":
		return diffCmd(args, stdout, stderr)
	case "checks":
		for _, c := range checks.All {
			extra := ""
			if c.LiveOnly {
				extra = " (live system only)"
			}
			if c.Slow {
				extra = " (slower; skipped by --fast)"
			}
			fmt.Fprintf(stdout, "%-11s %s%s\n", c.Name, c.Description, extra)
		}
		return 0
	case "version":
		fmt.Fprintln(stdout, "yantra", buildVersion())
		return 0
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "yantra: unknown command %q\n\n%s", cmd, usage)
		return 2
	}
}

func buildVersion() string {
	if version != "dev" {
		return version
	}
	if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
		return bi.Main.Version
	}
	return version
}

func parseFlags(name string, args []string, stderr io.Writer) (*opts, []string, error) {
	o := &opts{}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.root, "root", "/", "")
	fs.StringVar(&o.format, "format", "text", "")
	fs.StringVar(&o.out, "o", "", "")
	fs.StringVar(&o.only, "only", "", "")
	fs.StringVar(&o.skip, "skip", "", "")
	fs.StringVar(&o.minSev, "min-severity", "", "")
	fs.StringVar(&o.failOn, "fail-on", "", "")
	fs.BoolVar(&o.verbose, "v", false, "")
	fs.BoolVar(&o.verbose, "verbose", false, "")
	fs.BoolVar(&o.noColor, "no-color", false, "")
	fs.BoolVar(&o.fast, "fast", false, "")
	// Allow flags after positional arguments (yantra diff base.json --root /mnt).
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, nil, flag.ErrHelp
			}
			return nil, nil, err
		}
		args = fs.Args()
		if len(args) == 0 {
			break
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
	if o.format != "text" && o.format != "json" {
		return nil, nil, fmt.Errorf("--format must be text or json, not %q", o.format)
	}
	return o, pos, nil
}

func scanCmd(args []string, stdout, stderr io.Writer) int {
	o, pos, err := parseFlags("scan", args, stderr)
	if err != nil {
		return usageErr(err, stdout, stderr)
	}
	if len(pos) > 0 {
		return usageErr(fmt.Errorf("unexpected argument %q", pos[0]), stdout, stderr)
	}
	r, err := scan(o, stderr)
	if err != nil {
		fmt.Fprintln(stderr, "yantra:", err)
		return 2
	}
	return emit(o, r, stdout, stderr)
}

func usageErr(err error, stdout, stderr io.Writer) int {
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(stdout, usage)
		return 0
	}
	fmt.Fprintf(stderr, "yantra: %v\nRun 'yantra help' for usage.\n", err)
	return 2
}

func selectChecks(o *opts) ([]checks.Check, error) {
	known := map[string]bool{}
	for _, c := range checks.All {
		known[c.Name] = true
	}
	parse := func(s string) (map[string]bool, error) {
		m := map[string]bool{}
		for _, n := range strings.Split(s, ",") {
			n = strings.TrimSpace(n)
			if n == "" {
				continue
			}
			if !known[n] {
				return nil, fmt.Errorf("unknown check %q (see 'yantra checks')", n)
			}
			m[n] = true
		}
		return m, nil
	}
	only, err := parse(o.only)
	if err != nil {
		return nil, err
	}
	skip, err := parse(o.skip)
	if err != nil {
		return nil, err
	}
	var out []checks.Check
	for _, c := range checks.All {
		if (len(only) > 0 && !only[c.Name]) || skip[c.Name] || o.fast && c.Slow && !only[c.Name] {
			continue
		}
		out = append(out, c)
	}
	return out, nil
}

func scan(o *opts, stderr io.Writer) (*model.Report, error) {
	if runtime.GOOS != "linux" && o.root == "/" {
		return nil, fmt.Errorf("live scans need Linux; use --root DIR to scan an extracted Linux filesystem")
	}
	sel, err := selectChecks(o)
	if err != nil {
		return nil, err
	}
	f, err := fsroot.New(o.root)
	if err != nil {
		return nil, err
	}
	start := time.Now()
	ctx := checks.NewContext(f)
	r := &model.Report{Tool: "yantra", Version: buildVersion(), Root: f.Root(), Live: f.Live(),
		Started: start.UTC(), PkgDB: ctx.Pkg.Kind}
	if ctx.Pkg.Available() {
		r.PkgDB = fmt.Sprintf("%s (%d files)", ctx.Pkg.Kind, ctx.Pkg.Files())
	} else {
		ctx.Note("no supported package database (%s): files cannot be checked against their packages", ctx.Pkg.Kind)
	}
	r.Host = hostname(f)

	results := make([][]model.Finding, len(sel))
	took := make([]time.Duration, len(sel))
	var wg sync.WaitGroup
	for i, c := range sel {
		if c.LiveOnly && !f.Live() {
			ctx.Note("check %s needs a live system and was skipped", c.Name)
			continue
		}
		r.Checks = append(r.Checks, c.Name)
		wg.Add(1)
		go func(i int, c checks.Check) {
			defer wg.Done()
			defer func() {
				if p := recover(); p != nil {
					ctx.Note("check %s crashed and its results are missing: %v", c.Name, p)
				}
			}()
			t0 := time.Now()
			defer func() { took[i] = time.Since(t0) }()
			results[i] = c.Run(ctx)
		}(i, c)
	}
	wg.Wait()
	for i, rs := range results {
		r.Findings = append(r.Findings, rs...)
		if took[i] > 0 {
			r.Timings = append(r.Timings, model.Timing{Check: sel[i].Name, Duration: took[i].Round(time.Millisecond).String(), Millis: took[i].Milliseconds()})
		}
	}
	if r.Findings == nil {
		r.Findings = []model.Finding{}
	}
	order := make([]string, len(checks.All))
	for i, c := range checks.All {
		order[i] = c.Name
	}
	output.SortFindings(r.Findings, order)
	r.Notes = ctx.Notes()
	r.Duration = time.Since(start).Round(time.Millisecond).String()
	return r, nil
}

func hostname(f *fsroot.FS) string {
	if f.Live() {
		h, _ := os.Hostname()
		return h
	}
	b, _, err := f.ReadFile("/etc/hostname")
	if err != nil || strings.TrimSpace(string(b)) == "" {
		return "(image)"
	}
	return strings.TrimSpace(string(b))
}

func severities(o *opts) (min model.Severity, fail model.Severity, failSet bool, err error) {
	min = model.Low
	if o.format == "json" {
		min = model.Info
	}
	if o.minSev != "" {
		if min, err = model.ParseSeverity(o.minSev); err != nil {
			return
		}
	}
	if o.failOn != "" {
		failSet = true
		fail, err = model.ParseSeverity(o.failOn)
	}
	return
}

func writer(o *opts, stdout io.Writer) (io.Writer, func() error, error) {
	if o.out == "" || o.out == "-" {
		return stdout, func() error { return nil }, nil
	}
	fh, err := os.Create(o.out)
	if err != nil {
		return nil, nil, err
	}
	return fh, fh.Close, nil
}

func style(o *opts, w io.Writer) output.Style {
	color := !o.noColor && os.Getenv("NO_COLOR") == ""
	if fh, ok := w.(*os.File); !ok || !isTerminal(fh) {
		color = false
	}
	return output.Style{Color: color, Verbose: o.verbose}
}

func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func emit(o *opts, r *model.Report, stdout, stderr io.Writer) int {
	min, fail, failSet, err := severities(o)
	if err != nil {
		return usageErr(err, stdout, stderr)
	}
	w, closeFn, err := writer(o, stdout)
	if err != nil {
		fmt.Fprintln(stderr, "yantra:", err)
		return 2
	}
	if o.format == "json" {
		err = output.JSON(w, r, min)
	} else {
		output.TextOpts(w, r, min, style(o, w), o.verbose)
	}
	if cerr := closeFn(); err == nil {
		err = cerr
	}
	if err != nil {
		fmt.Fprintln(stderr, "yantra:", err)
		return 2
	}
	if o.out != "" && o.out != "-" {
		fmt.Fprintf(stderr, "yantra: wrote %d entries to %s\n", len(r.Findings), o.out)
	}
	if failSet {
		for _, f := range r.Findings {
			if f.Severity >= fail {
				return 1
			}
		}
	}
	return 0
}

func diffCmd(args []string, stdout, stderr io.Writer) int {
	o, pos, err := parseFlags("diff", args, stderr)
	if err != nil {
		return usageErr(err, stdout, stderr)
	}
	if len(pos) < 1 || len(pos) > 2 {
		return usageErr(fmt.Errorf("diff needs a baseline report (and optionally a second report)"), stdout, stderr)
	}
	base, err := output.LoadReport(pos[0])
	if err != nil {
		fmt.Fprintln(stderr, "yantra:", err)
		return 2
	}
	var cur *model.Report
	if len(pos) == 2 {
		if cur, err = output.LoadReport(pos[1]); err != nil {
			fmt.Fprintln(stderr, "yantra:", err)
			return 2
		}
	} else {
		if cur, err = scan(o, stderr); err != nil {
			fmt.Fprintln(stderr, "yantra:", err)
			return 2
		}
		// Compare like with like: a baseline from a subset of checks
		// should not report the other checks' entries as added.
		inBase := map[string]bool{}
		for _, c := range base.Checks {
			inBase[c] = true
		}
		kept := cur.Findings[:0]
		for _, f := range cur.Findings {
			if inBase[f.Check] {
				kept = append(kept, f)
			}
		}
		cur.Findings = kept
	}
	changes := output.Diff(base, cur)
	min, fail, failSet, err := severities(&opts{minSev: o.minSev, failOn: o.failOn, format: "json"})
	if err != nil {
		return usageErr(err, stdout, stderr)
	}
	var shown []output.Change
	for _, c := range changes {
		sev := model.Info
		if c.New != nil {
			sev = c.New.Severity
		} else if c.Old != nil {
			sev = c.Old.Severity
		}
		if sev >= min {
			shown = append(shown, c)
		}
	}
	w, closeFn, err := writer(o, stdout)
	if err != nil {
		fmt.Fprintln(stderr, "yantra:", err)
		return 2
	}
	if o.format == "json" {
		err = diffJSON(w, shown)
	} else {
		output.DiffText(w, shown, base, cur, style(o, w))
	}
	if cerr := closeFn(); err == nil {
		err = cerr
	}
	if err != nil {
		fmt.Fprintln(stderr, "yantra:", err)
		return 2
	}
	if failSet {
		for _, c := range shown {
			if c.Kind != "removed" && c.New.Severity >= fail {
				return 1
			}
		}
	}
	return 0
}

func diffJSON(w io.Writer, changes []output.Change) error {
	type item struct {
		Kind     string         `json:"kind"`
		Finding  *model.Finding `json:"finding"`
		Previous *model.Finding `json:"previous,omitempty"`
	}
	items := []item{}
	for _, c := range changes {
		it := item{Kind: c.Kind, Finding: c.New, Previous: c.Old}
		if c.Kind == "removed" {
			it.Finding, it.Previous = c.Old, nil
		}
		items = append(items, it)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(items)
}
