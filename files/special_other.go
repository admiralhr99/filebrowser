//go:build !unix

package files

import "os"

const nonBlock = 0

func clearNonBlock(*os.File) error { return nil }
