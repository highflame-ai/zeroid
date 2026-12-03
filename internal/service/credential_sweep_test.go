package service

import (
	"sync/atomic"
	"testing"
	"time"
)

// A stopped sweepSet runs nothing pending or new, and stop waits for a
// sweep already running.
func TestSweepSetStop(t *testing.T) {
	var w sweepSet
	var ran atomic.Int32
	w.after(time.Hour, func() { ran.Add(1) })

	started, release := make(chan struct{}), make(chan struct{})
	w.after(0, func() { close(started); <-release; ran.Add(10) })
	<-started
	stopped := make(chan struct{})
	go func() { w.stop(); close(stopped) }()
	select {
	case <-stopped:
		t.Fatal("stop returned while a sweep was running")
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	<-stopped
	w.after(0, func() { ran.Add(100) })
	time.Sleep(20 * time.Millisecond)
	if got := ran.Load(); got != 10 {
		t.Fatalf("ran %d, want only the running sweep (10)", got)
	}
}
