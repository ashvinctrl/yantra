//go:build !linux

package fsroot

import "io/fs"

// Non-Linux builds exist so the analysis logic can be unit tested anywhere.
// They cannot see owners, change times or extended attributes.
func fillSys(m *Meta, fi fs.FileInfo) {}

func (f *FS) Xattr(p, name string) ([]byte, error) { return nil, nil }
