// Package sandbox runs commands that can only access the files they are meant
// to. Unlike checks of the command line, this also covers whatever a command
// does by itself, including the other programs it starts.
package sandbox

import "errors"

// ErrUnavailable means that the system has no means to confine a command.
var ErrUnavailable = errors.New("commands cannot be confined to the scope of the user on this system, which requires Linux 6.2 or newer with Landlock enabled")

// Options describe what a command has access to.
type Options struct {
	// Scope is the directory that the command can read and change. Apart from
	// that, it can read the programs and libraries of the system.
	Scope string
	// Dir is the directory that the command starts in.
	Dir string
	// Hidden are files that the command cannot access even if they are in one
	// of the directories of the system. This does not apply to those in Scope.
	Hidden []string
	// Network tells whether the command can use the network, including services
	// that only listen on the local host.
	Network bool
}
