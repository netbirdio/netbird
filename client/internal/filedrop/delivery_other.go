//go:build windows || js

package filedrop

import "os"

type fileOwner struct{}

func destinationOwner(*os.Root) fileOwner {
	return fileOwner{}
}

func (fileOwner) apply(*os.Root, string) {}
