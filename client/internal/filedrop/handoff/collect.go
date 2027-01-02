package handoff

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"

	"github.com/netbirdio/netbird/client/internal/filedrop"
)

// Selection is what Collect found to send, and what it left out.
type Selection struct {
	Files   []Entry
	Sources []string
	Skipped []string
}

type root struct {
	name  string
	local string
}

// Collect lists the files under paths in a fixed order, walking folders when recursive is set.
func Collect(paths []string, recursive bool) (Selection, error) {
	roots, err := resolveRoots(paths)
	if err != nil {
		return Selection{}, err
	}

	sel := Selection{Sources: make([]string, 0, len(roots))}
	for _, r := range roots {
		sel.Sources = append(sel.Sources, r.local)
		if err := sel.collectRoot(r, recursive); err != nil {
			return Selection{}, err
		}
	}
	if len(sel.Files) == 0 {
		return Selection{}, errors.New("nothing to send")
	}
	slices.Sort(sel.Sources)
	return sel, nil
}

func (s *Selection) collectRoot(r root, recursive bool) error {
	info, err := os.Stat(r.local)
	if err != nil {
		return err
	}
	switch {
	case info.Mode().IsRegular():
		return s.add(Entry{Path: r.name, Local: r.local, Size: info.Size()})
	case info.IsDir() && recursive:
		return s.walkFolder(r)
	case info.IsDir():
		return fmt.Errorf("%s is a folder, use -r to send folders", r.local)
	default:
		return fmt.Errorf("%s is not a regular file or folder", r.local)
	}
}

func (s *Selection) walkFolder(r root) error {
	dir, err := filepath.EvalSymlinks(r.local)
	if err != nil {
		return err
	}
	return filepath.WalkDir(dir, func(local string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if !d.Type().IsRegular() {
			s.Skipped = append(s.Skipped, local)
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, local)
		if err != nil {
			return err
		}
		return s.add(Entry{Path: path.Join(r.name, filepath.ToSlash(rel)), Local: local, Size: info.Size()})
	})
}

func (s *Selection) add(e Entry) error {
	if len(s.Files) >= filedrop.MaxOfferFiles {
		return fmt.Errorf("more than %d files", filedrop.MaxOfferFiles)
	}
	s.Files = append(s.Files, e)
	return nil
}

func resolveRoots(paths []string) ([]root, error) {
	if len(paths) == 0 {
		return nil, errors.New("nothing to send")
	}

	roots := make([]root, 0, len(paths))
	names := make(map[string]string, len(paths))
	for _, p := range paths {
		local, err := filepath.Abs(p)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", p, err)
		}
		name := filepath.Base(local)
		if name == "." || name == ".." || name == string(filepath.Separator) {
			return nil, fmt.Errorf("cannot send %s", p)
		}
		if other, dup := names[name]; dup {
			return nil, fmt.Errorf("%s and %s have the same name", other, local)
		}
		names[name] = local
		roots = append(roots, root{name: name, local: local})
	}

	slices.SortFunc(roots, func(a, b root) int {
		return cmp.Compare(a.name, b.name)
	})
	return roots, nil
}
