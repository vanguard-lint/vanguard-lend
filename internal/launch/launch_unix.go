//go:build !windows

package launch

import (
	"os"
	"os/exec"
	"os/signal"
	"syscall"
)

func contain() (func(), error) { return func() {}, nil }

// relaySignals forwards termination signals. The terminal already delivers
// Ctrl+C to the agent, so this process only survives it.
func relaySignals(p *os.Process) func() {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	done := make(chan struct{})
	go func() {
		for {
			select {
			case s := <-ch:
				if s != os.Interrupt {
					_ = p.Signal(s)
				}
			case <-done:
				return
			}
		}
	}()
	return func() { signal.Stop(ch); close(done) }
}

// detached starts a background process in its own session, out of reach of
// the terminal's signals.
func detached() []*syscall.SysProcAttr {
	return []*syscall.SysProcAttr{{Setsid: true}}
}

func exitCode(e *exec.ExitError) int {
	if ws, ok := e.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return e.ExitCode()
}
