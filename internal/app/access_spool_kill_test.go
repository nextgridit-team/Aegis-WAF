package app

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The kill child appends batches until it is killed; the parent checks that
// every committed record survives and no request id is delivered twice.
func TestAccessSpoolKillChild(t *testing.T) {
	dir := os.Getenv("AEGIS_SPOOL_KILL_DIR")
	if dir == "" {
		t.Skip("parent drives this through AEGIS_SPOOL_KILL_DIR")
	}
	spool, e := newAccessSpool(dir, 64<<20, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	progress, e := os.OpenFile(filepath.Join(dir, "progress"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if e != nil {
		t.Fatal(e)
	}
	pid := os.Getpid()
	for i := 0; i < 100000; i++ {
		batch := make([]accessEvent, 20)
		for n := range batch {
			batch[n] = accessEvent{at: time.Now(), requestID: fmt.Sprintf("k%d-%d", pid, i*20+n), method: "GET", status: 200, peer: "127.0.0.1"}
		}
		if e := spool.Append(batch, time.Now()); e != nil {
			fmt.Fprintln(os.Stderr, "child append failed:", e) //nolint:errcheck,revive // best-effort report from the helper process before its exit
			//nolint:revive // helper-process exit is the standard re-exec pattern
			os.Exit(2)
		}
		if _, e := fmt.Fprintf(progress, "%d\n", (i+1)*20); e != nil {
			//nolint:revive // helper-process exit is the standard re-exec pattern
			os.Exit(2)
		}
	}
	//nolint:revive // helper-process exit is the standard re-exec pattern
	os.Exit(0)
}

func TestAccessSpoolKillRecovery(t *testing.T) {
	if os.Getenv("AEGIS_SPOOL_KILL_DIR") != "" {
		TestAccessSpoolKillChild(t)
		return
	}
	for round, delay := range []time.Duration{5 * time.Millisecond, 25 * time.Millisecond, 60 * time.Millisecond, 120 * time.Millisecond, 250 * time.Millisecond} {
		dir := t.TempDir()
		cmd := exec.CommandContext(context.Background(), os.Args[0], "-test.run=^TestAccessSpoolKillRecovery$", "-test.timeout=120s")
		cmd.Env = append(os.Environ(), "AEGIS_SPOOL_KILL_DIR="+dir)
		if e := cmd.Start(); e != nil {
			t.Fatal(e)
		}
		committed := 0
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			if data, e := os.ReadFile(filepath.Join(dir, "progress")); e == nil && len(data) > 0 {
				if last := parseSpoolProgress(string(data)); last >= 20 {
					committed = last
					break
				}
			}
			time.Sleep(time.Millisecond)
		}
		time.Sleep(delay)
		if e := cmd.Process.Kill(); e != nil {
			t.Fatal(e)
		}
		if e := cmd.Wait(); e == nil {
			t.Fatal("killed helper process must report a non-zero exit")
		}
		spool := testSpool(t, dir, 64<<20, time.Hour)
		seen := map[string]bool{}
		delivered, torn := 0, 0
		for {
			read, e := spool.next(time.Now())
			if e != nil {
				t.Fatalf("round %d: read: %v", round, e)
			}
			if read.TornEvents > 0 {
				torn += read.TornEvents
				continue
			}
			if read.Record == nil {
				break
			}
			for _, event := range read.Record.Events {
				if seen[event.RequestID] {
					t.Fatalf("round %d: request id delivered twice: %s", round, event.RequestID)
				}
				seen[event.RequestID] = true
			}
			delivered += len(read.Record.Events)
			spool.consume(len(read.Record.Events))
		}
		if torn > 20 {
			t.Fatalf("round %d: %d torn events, at most one batch can be torn", round, torn)
		}
		if delivered+torn < committed {
			t.Fatalf("round %d: delivered %d + torn %d < committed %d", round, delivered, torn, committed)
		}
		if e := spool.Append(spoolTestBatch(fmt.Sprintf("post%d", round)), time.Now()); e != nil {
			t.Fatalf("round %d: append after recovery: %v", round, e)
		}
		read, e := spool.next(time.Now())
		if e != nil || read.Record == nil || read.Record.Events[0].RequestID != fmt.Sprintf("post%d", round) {
			t.Fatalf("round %d: post-recovery record: %+v %v", round, read, e)
		}
		spool.consume(1)
	}
}

// parseSpoolProgress reports the committed event count from the child's
// progress file: the last complete line. Lines are written only after the
// record is fsynced, so the value is a durable lower bound.
func parseSpoolProgress(data string) int {
	last := 0
	for _, line := range strings.Split(data, "\n") {
		if n, e := strconv.Atoi(strings.TrimSpace(line)); e == nil && n > last {
			last = n
		}
	}
	return last
}
