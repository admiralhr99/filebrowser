package fbhttp

import (
	"context"
	"sync"
)

// uploadGate lets a single request at a time write to each file. Requests to
// the same upload overlap when a client resumes over a new connection while the
// server still waits for data on the broken one. Hence the request that comes
// last is the one that counts: it interrupts the previous one instead of being
// turned away for as long as that takes to time out.
type uploadGate struct {
	mux   sync.Mutex
	files map[string]*gatedFile
}

type gatedFile struct {
	turn      chan struct{} // holds an element while a request has its turn
	requests  int           // that have or wait for their turn
	interrupt func()        // interrupts the request that has its turn
}

var tusGate = &uploadGate{files: map[string]*gatedFile{}}

// enter waits for the request's turn to write to the file at path. It has to
// call leave when done, any number of times. interrupt is called if another
// request arrives before that, and has to make this one finish early.
func (g *uploadGate) enter(ctx context.Context, path string, interrupt func()) (leave func(), err error) {
	g.mux.Lock()
	file, ok := g.files[path]
	if !ok {
		file = &gatedFile{turn: make(chan struct{}, 1)}
		g.files[path] = file
	}
	file.requests++
	if file.interrupt != nil {
		file.interrupt()
	}
	g.mux.Unlock()

	select {
	case file.turn <- struct{}{}:
	case <-ctx.Done():
		g.mux.Lock()
		defer g.mux.Unlock()
		g.drop(path, file)
		return nil, ctx.Err()
	}

	g.mux.Lock()
	defer g.mux.Unlock()
	file.interrupt = interrupt
	if file.requests > 1 {
		// Another one arrived before this one could be interrupted.
		interrupt()
	}

	return sync.OnceFunc(func() {
		g.mux.Lock()
		defer g.mux.Unlock()
		file.interrupt = nil
		<-file.turn
		g.drop(path, file)
	}), nil
}

func (g *uploadGate) drop(path string, file *gatedFile) {
	file.requests--
	if file.requests == 0 {
		delete(g.files, path)
	}
}
