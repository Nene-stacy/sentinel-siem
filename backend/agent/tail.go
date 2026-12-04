package main

import (
	"bufio"
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"strings"
	"time"
)

var pollInterval = 500 * time.Millisecond

// Record is one complete log line, ready to ship.
type Record struct {
	Kind  string
	Line  string
	ID    string
	File  string
	Inode uint64
	End   int64

	// Observations (Kind == KindTelemetry) carry structured facts
	// instead of a log line, and have no file position to confirm.
	Type string
	Time string
	Data map[string]any
}

// Tailer follows one log file: it survives rotation and truncation,
// never emits half-written lines, and starts where the server last
// confirmed receipt.
type Tailer struct {
	Kind          string
	Path          string
	State         *State
	Out           chan<- Record
	Status        *Status
	FromBeginning bool
	MaxLineBytes  int
}

func recordID(path string, inode uint64, start int64) string {
	sum := sha1.Sum([]byte(path))
	return fmt.Sprintf("%s:%d:%d", hex.EncodeToString(sum[:])[:8], inode, start)
}

func (t *Tailer) Run(ctx context.Context) {
	for ctx.Err() == nil {
		if err := t.follow(ctx); err != nil && ctx.Err() == nil {
			t.Status.SetUnreadable(t.Path, err)
			sleep(ctx, 5*time.Second)
		}
	}
}

func sleep(ctx context.Context, d time.Duration) {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// follow reads one open file until it is rotated away.
func (t *Tailer) follow(ctx context.Context) error {
	file, err := os.Open(t.Path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Not there yet (e.g. web server installed later): keep waiting.
			t.Status.ClearUnreadable(t.Path)
			sleep(ctx, 2*time.Second)
			return nil
		}
		return err
	}
	defer file.Close()

	t.Status.ClearUnreadable(t.Path)

	info, err := file.Stat()
	if err != nil {
		return err
	}

	inode := fileInode(info)
	offset := t.startOffset(inode, info.Size())

	if _, err := file.Seek(offset, io.SeekStart); err != nil {
		return err
	}

	reader := bufio.NewReaderSize(file, 64*1024)
	var partial []byte
	partialStart := offset
	skipping := false // inside an over-long line

	// Emits every complete line currently available.
	drain := func() (int, error) {
		count := 0

		for {
			chunk, err := reader.ReadSlice('\n')

			if len(chunk) > 0 {
				if len(partial) == 0 {
					partialStart = offset
				}
				offset += int64(len(chunk))

				if !skipping {
					partial = append(partial, chunk...)
				}
				if len(partial) > t.MaxLineBytes+1 {
					partial = partial[:t.MaxLineBytes+1]
					skipping = true
				}
			}

			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}

			if err != nil {
				return count, nil // io.EOF: wait for more
			}

			line := strings.TrimRight(string(partial), "\r\n")
			if len(line) > t.MaxLineBytes {
				line = line[:t.MaxLineBytes]
			}

			start := partialStart
			partial = partial[:0]
			skipping = false

			if strings.TrimSpace(line) == "" {
				continue
			}

			record := Record{
				Kind: t.Kind, Line: line, File: t.Path, Inode: inode, End: offset,
				ID: recordID(t.Path, inode, start),
			}

			select {
			case t.Out <- record:
				count++
			case <-ctx.Done():
				return count, ctx.Err()
			}
		}
	}

	for ctx.Err() == nil {
		if _, err := drain(); err != nil {
			return nil
		}

		current, err := os.Stat(t.Path)

		switch {
		case err != nil:
			// Removed; wait for it to come back.
		case fileInode(current) != inode:
			// Rotated. Read anything written to the old file just before
			// the switch, then follow the new file.
			if n, _ := drain(); n > 0 {
				continue
			}
			return nil
		case current.Size() < offset:
			log.Printf("log %s was truncated, reading from the start", t.Path)
			t.State.Reset(t.Path, inode, 0)
			return nil
		}

		sleep(ctx, pollInterval)
	}

	return nil
}

func (t *Tailer) startOffset(inode uint64, size int64) int64 {
	if position, ok := t.State.Get(t.Path); ok {
		if position.Inode == inode && position.Offset <= size {
			return position.Offset
		}
		// A different or shorter file: the log was rotated while the
		// agent was stopped. Read the new file from its start.
		return 0
	}

	if t.FromBeginning {
		return 0
	}

	// First time seeing this log: only watch what happens from now on,
	// and remember that, so a restart does not skip what comes next.
	t.State.Reset(t.Path, inode, size)
	return size
}
