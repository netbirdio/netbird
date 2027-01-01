//go:build windows || js

package filedrop

import "os"

type fileOwner struct{}

func openDestination(dir, _ string, create bool) (*os.Root, fileOwner, error) {
	if create {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, fileOwner{}, err
		}
	}
	root, err := os.OpenRoot(dir)
	return root, fileOwner{}, err
}

func processOwner() string {
	return ""
}

func (fileOwner) apply(*os.Root, string) {}
