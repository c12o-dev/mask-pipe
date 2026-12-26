// Package runcmd runs a command with its stdout and stderr redacted.
package runcmd

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/signal"
	"sync"
	"syscall"

	"github.com/c12o-dev/mask-pipe/internal/engine"
)

// Exit codes for a command that could not be started, as shells use them.
const (
	notExecutable = 126
	notFound      = 127
	signalBase    = 128
)

// Run executes argv and returns its exit code. The command keeps the caller's
// stdin and environment. Its output goes through pipes, not a terminal, so
// programs that check for one behave as they do in a pipeline.
func Run(e *engine.Engine, argv []string, stdin io.Reader, stdout, stderr io.Writer) int {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin = stdin
	// Start and Wait are used with explicit pipes because output must be
	// drained completely before Wait closes them.
	outPipe, err1 := cmd.StdoutPipe()
	errPipe, err2 := cmd.StderrPipe()
	if err := errors.Join(err1, err2); err != nil {
		fmt.Fprintf(stderr, "mask-pipe: %v\n", err)
		return 1
	}

	signals := make(chan os.Signal, 4)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)

	if err := cmd.Start(); err != nil {
		fmt.Fprintf(stderr, "mask-pipe: cannot run %s: %v\n", argv[0], reason(err))
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, fs.ErrNotExist) {
			return notFound
		}
		return notExecutable
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			select {
			case s := <-signals:
				// The terminal delivers Ctrl-C to the command as well. Stay
				// alive so that what it prints while stopping is redacted.
				if s != os.Interrupt {
					cmd.Process.Signal(s)
				}
			case <-done:
				return
			}
		}
	}()

	var wg sync.WaitGroup
	var outErr, errErr error
	wg.Go(func() { _, outErr = e.Pump(stdout, outPipe) })
	wg.Go(func() { _, errErr = e.Pump(stderr, errPipe) })
	wg.Wait()
	err := cmd.Wait()

	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return signalBase + int(ws.Signal())
		}
		return exit.ExitCode()
	case err != nil || outErr != nil || errErr != nil:
		fmt.Fprintf(stderr, "mask-pipe: %v\n", errors.Join(err, outErr, errErr))
		return 1
	}
	return 0
}

// reason drops the path that exec errors repeat.
func reason(err error) error {
	var ee *exec.Error
	if errors.As(err, &ee) {
		return ee.Err
	}
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}
