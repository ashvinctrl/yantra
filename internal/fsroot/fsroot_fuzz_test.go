package fsroot

import (
	"os"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// FuzzResolve checks the property --root depends on: whatever symlinks an
// image contains, Resolve returns a clean absolute target path, so Host()
// always lands inside the root and an image can never make yantra read
// the analyst's own files.
func FuzzResolve(f *testing.F) {
	for _, s := range []string{
		"/etc/x|../../../../etc/passwd|/etc/x",
		"/a|/a|/a/b",
		"/l1|l2|/l1",
		"/d/l|../../..|/d/l/etc/shadow",
		"/x|/proc/self/root|/x/etc",
		"/y|//../..//./y|/y/z",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, spec string) {
		parts := strings.SplitN(spec, "|", 3)
		if len(parts) != 3 || len(spec) > 300 || strings.ContainsAny(spec, "\x00\\:") {
			return
		}
		link, target, query := parts[0], parts[1], parts[2]
		root := t.TempDir()
		fs, err := New(root)
		if err != nil {
			t.Fatal(err)
		}
		lp := path.Clean("/" + link)
		if lp == "/" {
			return
		}
		host := fs.Host(lp)
		if !strings.HasPrefix(host, root) {
			t.Fatalf("Host(%q) = %q escapes %q", lp, host, root)
		}
		if err := os.MkdirAll(filepath.Dir(host), 0o755); err != nil {
			return
		}
		if err := os.Symlink(filepath.FromSlash(target), host); err != nil {
			t.Skip("symlinks unavailable")
		}
		got, _ := fs.Resolve(query)
		if !strings.HasPrefix(got, "/") || path.Clean(got) != got {
			t.Fatalf("Resolve(%q) with %s -> %q gave unclean path %q", query, lp, target, got)
		}
		if h := fs.Host(got); !strings.HasPrefix(h, root) {
			t.Fatalf("Resolve(%q) = %q maps outside the root: %q", query, got, h)
		}
	})
}
