//go:build linux

package helper

import (
	"context"
	"testing"
	"time"
)

// The receiver ending first must end the pipe (io.Pipe left the sender
// blocked on its write for ever, even after the deadline).
func TestPipeReceiverEndsFirst(t *testing.T) {
	h := New(&OS{})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := h.pipeEnv(ctx, nil, []string{"yes"}, []string{"head", "-c1"})
		done <- err
	}()
	select {
	case err := <-done:
		// the sender was cut off: not everything arrived, so it is an error
		if err == nil {
			t.Fatal("a cut-off sender reported as success")
		}
		if ctx.Err() != nil {
			t.Fatal("ended only by the deadline")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("pipe hangs when the receiver ends first")
	}
	// a normal pipe still works and reports the receiver's failure
	if out, err := h.pipeEnv(context.Background(), nil, []string{"printf", "abc"}, []string{"grep", "-q", "abc"}); err != nil {
		t.Fatalf("normal pipe: %v %s", err, out)
	}
	if _, err := h.pipeEnv(context.Background(), nil, []string{"printf", "abc"}, []string{"grep", "-q", "xyz"}); err == nil {
		t.Fatal("receiver's failure not reported")
	}
}
