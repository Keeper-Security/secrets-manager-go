//go:build !unix

package core

import "os"

// openNoBlock opens a file for reading. Windows has no FIFOs at a file path.
func openNoBlock(path string) (*os.File, error) {
	return os.Open(path)
}
