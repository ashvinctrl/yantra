// Package output renders reports as text or JSON and compares a report with
// a saved baseline.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/ashvinctrl/yantra/internal/model"
)

type Style struct {
	Color   bool
	Verbose bool // show targets and file metadata
}

var sevColor = map[model.Severity]string{
	model.Info: "\x1b[2m", model.Low: "\x1b[36m", model.Medium: "\x1b[33m",
	model.High: "\x1b[31m", model.Critical: "\x1b[1;37;41m",
}

func (s Style) sev(v model.Severity) string {
	label := fmt.Sprintf("%-8s", strings.ToUpper(v.String()))
	if !s.Color {
		return label
	}
	return sevColor[v] + label + "\x1b[0m"
}

func (s Style) dim(t string) string {
	if !s.Color {
		return t
	}
	return "\x1b[2m" + t + "\x1b[0m"
}

// SortFindings orders by severity (worst first), then check order, then path.
func SortFindings(fs []model.Finding, checkOrder []string) {
	idx := map[string]int{}
	for i, c := range checkOrder {
		idx[c] = i
	}
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Severity != b.Severity {
			return a.Severity > b.Severity
		}
		if idx[a.Check] != idx[b.Check] {
			return idx[a.Check] < idx[b.Check]
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Line < b.Line
	})
}

// Text writes findings at or above min.
func Text(w io.Writer, r *model.Report, min model.Severity, st Style) {
	TextOpts(w, r, min, st, false)
}

// TextOpts is Text with an option to list how long each check took.
func TextOpts(w io.Writer, r *model.Report, min model.Severity, st Style, timings bool) {
	counts := map[model.Severity]int{}
	shown := 0
	for _, f := range r.Findings {
		counts[f.Severity]++
		if f.Severity < min {
			continue
		}
		shown++
		writeFinding(w, f, st)
	}
	if shown == 0 {
		fmt.Fprintf(w, "No findings at or above %s.\n", min)
	}
	fmt.Fprintln(w)
	target := r.Root
	if r.Live {
		target = "live system"
	}
	fmt.Fprintf(w, "%s %s scanned %s (%s) in %s, package db: %s\n", r.Tool, r.Version, r.Host, target, r.Duration, r.PkgDB)
	var parts []string
	for s := model.Critical; s >= model.Info; s-- {
		parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
	}
	fmt.Fprintf(w, "%d entries: %s\n", len(r.Findings), strings.Join(parts, ", "))
	if min > model.Info && counts[model.Info] > 0 {
		fmt.Fprintln(w, st.dim("Info entries are inventory with nothing suspicious; show them with --min-severity info."))
	}
	for _, n := range r.Notes {
		fmt.Fprintln(w, st.dim("note: "+n))
	}
	if timings && len(r.Timings) > 0 {
		ts := append([]model.Timing(nil), r.Timings...)
		sort.Slice(ts, func(i, j int) bool { return ts[i].Millis > ts[j].Millis })
		var parts []string
		for _, t := range ts {
			parts = append(parts, t.Check+" "+t.Duration)
		}
		fmt.Fprintln(w, st.dim("check times: "+strings.Join(parts, ", ")))
	}
}

func writeFinding(w io.Writer, f model.Finding, st Style) {
	loc := f.Path
	if f.Line > 0 {
		loc = fmt.Sprintf("%s:%d", f.Path, f.Line)
	}
	tech := ""
	if f.Technique != "" {
		tech = " [" + f.Technique + "]"
	}
	fmt.Fprintf(w, "%s %s%s\n", st.sev(f.Severity), f.Title, st.dim(tech))
	fmt.Fprintf(w, "         %s\n", loc)
	if f.Entry != "" && f.Entry != f.Title {
		e := f.Entry
		if len(e) > 300 {
			e = e[:300] + "..."
		}
		fmt.Fprintf(w, "         %s\n", st.dim(e))
	}
	for _, r := range f.Reasons {
		fmt.Fprintf(w, "         - %s\n", r)
	}
	if st.Verbose {
		files := []*model.FileInfo{}
		if f.File != nil {
			files = append(files, f.File)
		}
		files = append(files, f.Targets...)
		for _, fi := range files {
			if !fi.Exists {
				fmt.Fprintf(w, "         %s\n", st.dim("file "+fi.Path+": missing"))
				continue
			}
			pkg := fi.PkgStatus
			if fi.Package != "" {
				pkg += " (" + fi.Package + ")"
			}
			fmt.Fprintf(w, "         %s\n", st.dim(fmt.Sprintf("file %s %s uid=%d mtime=%s sha256=%.16s %s",
				fi.Path, fi.Mode, fi.UID, fi.MTime.Format("2006-01-02T15:04Z"), fi.SHA256, pkg)))
		}
	}
	fmt.Fprintln(w)
}

// JSON writes the report. Findings below min are dropped unless min is info.
func JSON(w io.Writer, r *model.Report, min model.Severity) error {
	cp := *r
	cp.Findings = nil
	for _, f := range r.Findings {
		if f.Severity >= min {
			cp.Findings = append(cp.Findings, f)
		}
	}
	if cp.Findings == nil {
		cp.Findings = []model.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(cp)
}

// LoadReport reads a JSON report written by JSON.
func LoadReport(p string) (*model.Report, error) {
	b, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var r model.Report
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s is not a yantra JSON report: %w", p, err)
	}
	if r.Tool != "yantra" {
		return nil, fmt.Errorf("%s is not a yantra JSON report", p)
	}
	return &r, nil
}

type Change struct {
	Kind string // added, removed, changed
	Old  *model.Finding
	New  *model.Finding
}

// Diff compares a baseline with a new report by finding ID.
func Diff(base, cur *model.Report) []Change {
	old := map[string]*model.Finding{}
	for i := range base.Findings {
		old[base.Findings[i].ID] = &base.Findings[i]
	}
	var out []Change
	seen := map[string]bool{}
	for i := range cur.Findings {
		n := &cur.Findings[i]
		seen[n.ID] = true
		o, ok := old[n.ID]
		switch {
		case !ok:
			out = append(out, Change{Kind: "added", New: n})
		case o.Fingerprint() != n.Fingerprint():
			out = append(out, Change{Kind: "changed", Old: o, New: n})
		}
	}
	for i := range base.Findings {
		o := &base.Findings[i]
		if !seen[o.ID] {
			out = append(out, Change{Kind: "removed", Old: o})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return sevOf(out[i]) > sevOf(out[j])
	})
	return out
}

func sevOf(c Change) model.Severity {
	if c.New != nil {
		return c.New.Severity
	}
	return c.Old.Severity
}

// DiffText prints the changes.
func DiffText(w io.Writer, changes []Change, base, cur *model.Report, st Style) {
	if len(changes) == 0 {
		fmt.Fprintf(w, "No changes since the baseline taken %s.\n", base.Started.Format("2006-01-02 15:04 MST"))
		return
	}
	for _, c := range changes {
		switch c.Kind {
		case "added":
			fmt.Fprintf(w, "+ ADDED   ")
			writeFinding(w, *c.New, st)
		case "removed":
			fmt.Fprintf(w, "- REMOVED ")
			writeFinding(w, *c.Old, st)
		case "changed":
			fmt.Fprintf(w, "~ CHANGED ")
			writeFinding(w, *c.New, st)
			for _, d := range fileDiffs(c.Old, c.New) {
				fmt.Fprintf(w, "         * %s\n", d)
			}
			fmt.Fprintln(w)
		}
	}
	a, r, ch := 0, 0, 0
	for _, c := range changes {
		switch c.Kind {
		case "added":
			a++
		case "removed":
			r++
		default:
			ch++
		}
	}
	fmt.Fprintf(w, "%d added, %d removed, %d changed since the baseline taken %s.\n", a, r, ch, base.Started.Format("2006-01-02 15:04 MST"))
}

func fileDiffs(o, n *model.Finding) []string {
	var out []string
	if strings.Join(strings.Fields(o.Entry), " ") != strings.Join(strings.Fields(n.Entry), " ") {
		out = append(out, fmt.Sprintf("entry was: %s", o.Entry))
	}
	files := func(f *model.Finding) map[string]*model.FileInfo {
		m := map[string]*model.FileInfo{}
		if f.File != nil {
			m[f.File.Path] = f.File
		}
		for _, t := range f.Targets {
			m[t.Path] = t
		}
		return m
	}
	of, nf := files(o), files(n)
	keys := []string{}
	for k := range nf {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		a, b := of[k], nf[k]
		switch {
		case a == nil:
			out = append(out, k+" is newly referenced")
		case a.SHA256 != b.SHA256:
			out = append(out, fmt.Sprintf("%s content changed (sha256 %.12s -> %.12s)", k, a.SHA256, b.SHA256))
		case a.Mode != b.Mode:
			out = append(out, fmt.Sprintf("%s mode %s -> %s", k, a.Mode, b.Mode))
		case a.UID != b.UID:
			out = append(out, fmt.Sprintf("%s owner uid %d -> %d", k, a.UID, b.UID))
		case a.Exists != b.Exists:
			out = append(out, fmt.Sprintf("%s exists %t -> %t", k, a.Exists, b.Exists))
		}
	}
	return out
}
