//go:build !unix

package test

import "errors"

func makeFifo(string) error { return errors.New("no FIFOs on this platform") }
