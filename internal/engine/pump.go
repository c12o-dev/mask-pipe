package engine

import (
	"io"
	"time"
)

// idleAfter is how long input must pause before an unfinished line is shown.
const idleAfter = 100 * time.Millisecond

// Pump copies r to w through a new Stream until r ends.
func (e *Engine) Pump(w io.Writer, r io.Reader) (*Stream, error) {
	type chunk struct {
		data []byte
		err  error
	}
	const size = 64 << 10
	chunks := make(chan chunk)
	free := make(chan []byte, 2)
	free <- make([]byte, size)
	free <- make([]byte, size)
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			var b []byte
			select {
			case b = <-free:
			case <-done:
				return
			}
			n, err := r.Read(b[:size])
			select {
			case chunks <- chunk{b[:n], err}:
			case <-done:
				return
			}
			if err != nil {
				return
			}
		}
	}()

	s := e.NewStream(w)
	timer := time.NewTimer(idleAfter)
	defer timer.Stop()
	for {
		select {
		case c := <-chunks:
			if _, err := s.Write(c.data); err != nil {
				return s, err
			}
			if c.err != nil {
				err := s.Close()
				if c.err != io.EOF {
					err = c.err
				}
				return s, err
			}
			free <- c.data[:0]
			timer.Reset(idleAfter)
		case <-timer.C:
			if err := s.Idle(); err != nil {
				return s, err
			}
		}
	}
}
