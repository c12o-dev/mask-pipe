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
	streams, closeWriters, err := connect(cmd, stdout, stderr)
	if err != nil {
		fmt.Fprintf(stderr, "mask-pipe: %v\n", err)
		return 1
	}

	signals := make(chan os.Signal, 4)
	for _, s := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		if !signal.Ignored(s) { // nohup, for one, ignores SIGHUP on purpose
			signal.Notify(signals, s)
		}
	}
	defer signal.Stop(signals)
	// On a terminal, Ctrl-C reaches the command by itself.
	forwardInterrupt := !IsTerminal(stdin) && !IsTerminal(stdout) && !IsTerminal(stderr)

	err = cmd.Start()
	closeWriters()
	if err != nil {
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
				// Stay alive in any case, so that what the command prints
				// while stopping is redacted.
				if s != os.Interrupt || forwardInterrupt {
					cmd.Process.Signal(s)
				}
			case <-done:
				return
			}
		}
	}()

	var wg sync.WaitGroup
	errs := make([]error, len(streams))
	for i, st := range streams {
		wg.Go(func() {
			if _, errs[i] = e.Pump(st.to, st.from); errs[i] != nil {
				// Output is lost, but the command must not block on it.
				io.Copy(io.Discard, st.from)
			}
			st.from.Close()
		})
	}
	wg.Wait()
	err = cmd.Wait()

	code := 0
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		err = nil
		code = exit.ExitCode()
		if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			code = signalBase + int(ws.Signal())
		}
	}
	if err := errors.Join(append(errs, err)...); err != nil {
		fmt.Fprintf(stderr, "mask-pipe: %v\n", err)
		if code == 0 {
			code = 1
		}
	}
	return code
}

// stream is one pipe from the command and where its output belongs.
type stream struct {
	from *os.File
	to   io.Writer
}

// connect gives the command pipes for its output. If stdout and stderr end up
// in the same place, as on a terminal or with 2>&1, they share one pipe,
// because only then does their order survive.
func connect(cmd *exec.Cmd, stdout, stderr io.Writer) (streams []stream, closeWriters func(), err error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, err
	}
	cmd.Stdout, cmd.Stderr = w, w
	streams = append(streams, stream{r, stdout})
	writers := []*os.File{w}
	if !sameFile(stdout, stderr) {
		r2, w2, err := os.Pipe()
		if err != nil {
			return nil, nil, errors.Join(err, r.Close(), w.Close())
		}
		cmd.Stderr = w2
		streams = append(streams, stream{r2, stderr})
		writers = append(writers, w2)
	}
	return streams, func() {
		for _, w := range writers {
			w.Close()
		}
	}, nil
}

func sameFile(a, b io.Writer) bool {
	fa, ok1 := a.(*os.File)
	fb, ok2 := b.(*os.File)
	if !ok1 || !ok2 {
		return false
	}
	ia, err1 := fa.Stat()
	ib, err2 := fb.Stat()
	return err1 == nil && err2 == nil && os.SameFile(ia, ib)
}

// IsTerminal reports whether v is a character device, such as a terminal.
func IsTerminal(v any) bool {
	f, ok := v.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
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
