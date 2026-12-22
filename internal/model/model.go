// Package model holds the types shared by checks, output and baselines.
package model

import (
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Severity orders findings. Info means "inventoried, nothing suspicious".
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var sevNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return sevNames[s]
}

// ParseSeverity accepts the lower-case names used in output.
func ParseSeverity(s string) (Severity, error) {
	for i, n := range sevNames {
		if strings.EqualFold(s, n) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (want info, low, medium, high or critical)", s)
}

func (s Severity) MarshalJSON() ([]byte, error) { return json.Marshal(s.String()) }

func (s *Severity) UnmarshalJSON(b []byte) error {
	var str string
	if err := json.Unmarshal(b, &str); err != nil {
		return err
	}
	v, err := ParseSeverity(str)
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Package ownership states for a file.
const (
	PkgUnknown    = ""                  // no package database available
	PkgUnowned    = "unowned"           // no installed package ships this path
	PkgOwned      = "owned"             // owned, but the database has no checksum for it
	PkgVerified   = "verified"          // owned and the checksum matches
	PkgModified   = "modified"          // owned and the checksum does NOT match
	PkgConfEdited = "conffile-modified" // a package conffile that was edited (normal for admins)
)

// FileInfo is the metadata recorded for every file a finding points at.
type FileInfo struct {
	Path      string    `json:"path"`
	Exists    bool      `json:"exists"`
	Mode      string    `json:"mode,omitempty"`
	UID       int       `json:"uid"`
	GID       int       `json:"gid"`
	Size      int64     `json:"size,omitempty"`
	MTime     time.Time `json:"mtime,omitempty"`
	CTime     time.Time `json:"ctime,omitempty"`
	SHA256    string    `json:"sha256,omitempty"`
	Package   string    `json:"package,omitempty"`
	PkgStatus string    `json:"package_status,omitempty"`
}

// Finding is one persistence entry: a cron line, an enabled unit, an
// authorized key, a SUID file and so on. Every entry is reported, with
// Severity Info when nothing about it looks wrong, so that baselines cover
// the whole inventory and not just the alerts.
type Finding struct {
	ID        string      `json:"id"`
	Check     string      `json:"check"`
	Technique string      `json:"technique,omitempty"`
	Severity  Severity    `json:"severity"`
	Title     string      `json:"title"`
	Path      string      `json:"path"`
	Line      int         `json:"line,omitempty"`
	Entry     string      `json:"entry,omitempty"`
	Reasons   []string    `json:"reasons,omitempty"`
	File      *FileInfo   `json:"file,omitempty"`
	Targets   []*FileInfo `json:"targets,omitempty"`
}

// Raise bumps the severity to at least s and records why.
func (f *Finding) Raise(s Severity, reason string) {
	if s > f.Severity {
		f.Severity = s
	}
	for _, r := range f.Reasons {
		if r == reason {
			return
		}
	}
	f.Reasons = append(f.Reasons, reason)
}

// SetID derives a stable identifier from what the entry is, not from its
// contents, so a baseline can tell "this cron line changed" from "a new cron
// line appeared". Line numbers are left out on purpose: inserting a line above
// an entry must not make it look new.
func (f *Finding) SetID() {
	h := sha1.Sum([]byte(f.Check + "\x00" + f.Path + "\x00" + normalizeEntry(f.Entry)))
	f.ID = hex.EncodeToString(h[:8])
}

func normalizeEntry(s string) string { return strings.Join(strings.Fields(s), " ") }

// Fingerprint changes whenever the entry's content or any file it points at
// changes. Used by baseline diffs.
func (f *Finding) Fingerprint() string {
	var b strings.Builder
	b.WriteString(normalizeEntry(f.Entry))
	add := func(fi *FileInfo) {
		if fi == nil {
			return
		}
		fmt.Fprintf(&b, "|%s:%t:%s:%s:%d", fi.Path, fi.Exists, fi.SHA256, fi.Mode, fi.UID)
	}
	add(f.File)
	for _, t := range f.Targets {
		add(t)
	}
	h := sha1.Sum([]byte(b.String()))
	return hex.EncodeToString(h[:])
}

// Report is the full result of one scan.
type Report struct {
	Tool     string    `json:"tool"`
	Version  string    `json:"version"`
	Host     string    `json:"host"`
	Root     string    `json:"root"`
	Live     bool      `json:"live"`
	Started  time.Time `json:"started"`
	Duration string    `json:"duration"`
	PkgDB    string    `json:"package_db"`
	Checks   []string  `json:"checks"`
	Notes    []string  `json:"notes,omitempty"`
	Timings  []Timing  `json:"timings,omitempty"`
	Findings []Finding `json:"findings"`
}

// Timing is how long one check took.
type Timing struct {
	Check    string `json:"check"`
	Duration string `json:"duration"`
	Millis   int64  `json:"ms"`
}
