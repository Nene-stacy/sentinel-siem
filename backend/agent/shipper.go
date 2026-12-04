package main

import (
	"context"
	"fmt"
	"log"
	"math/rand"
	"net/http"
	"time"
)

// Shipper batches records and delivers them to SEER. A position is
// confirmed in the state file only after the server accepted the lines,
// so nothing is lost across crashes, outages or restarts. While SEER is
// unreachable the shipper keeps retrying; the tailers wait (the log
// files themselves are the buffer), so memory use stays bounded.
type Shipper struct {
	Client    *Client
	In        <-chan Record
	State     *State
	Status    *Status
	BatchSize int
	Flush     time.Duration

	// Overridable in tests.
	MinBackoff time.Duration
	MaxBackoff time.Duration
}

type outRecord struct {
	Log  string         `json:"log,omitempty"`
	ID   string         `json:"id"`
	Type string         `json:"type,omitempty"`
	Time string         `json:"time,omitempty"`
	Data map[string]any `json:"data,omitempty"`
}

type outBatch struct {
	SourceType string      `json:"source_type"`
	Records    []outRecord `json:"records"`
}

func (s *Shipper) Run(ctx context.Context) {
	if s.MinBackoff == 0 {
		s.MinBackoff = time.Second
	}
	if s.MaxBackoff == 0 {
		s.MaxBackoff = time.Minute
	}

	var batch []Record
	ticker := time.NewTicker(s.Flush)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			// Final, brief attempt so a clean shutdown loses nothing.
			if len(batch) > 0 {
				final, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				s.deliver(final, batch, true)
				cancel()
			}
			return

		case record := <-s.In:
			batch = append(batch, record)

			if len(batch) >= s.BatchSize {
				s.deliver(ctx, batch, false)
				batch = nil
			}

		case <-ticker.C:
			if len(batch) > 0 {
				s.deliver(ctx, batch, false)
				batch = nil
			}
		}
	}
}

// deliver sends the batch, retrying until it is accepted or can never
// be accepted. With once set it tries a single time.
func (s *Shipper) deliver(ctx context.Context, batch []Record, once bool) {
	backoff := s.MinBackoff

	for ctx.Err() == nil {
		outcome, wait := s.attempt(ctx, batch)

		switch outcome {
		case outcomeDone:
			s.Status.ClearError()
			return

		case outcomeSplit:
			middle := len(batch) / 2
			s.deliver(ctx, batch[:middle], once)
			s.deliver(ctx, batch[middle:], once)
			return
		}

		if once {
			return
		}

		if wait == 0 {
			wait = backoff + time.Duration(rand.Int63n(int64(backoff)/2+1))
			backoff = min(backoff*2, s.MaxBackoff)
		}

		sleep(ctx, wait)
	}
}

type outcome int

const (
	outcomeDone outcome = iota
	outcomeRetry
	outcomeSplit
)

func (s *Shipper) attempt(ctx context.Context, batch []Record) (outcome, time.Duration) {
	grouped := map[string]*outBatch{}
	var order []string

	for _, record := range batch {
		group, ok := grouped[record.Kind]
		if !ok {
			group = &outBatch{SourceType: record.Kind}
			grouped[record.Kind] = group
			order = append(order, record.Kind)
		}
		if record.Kind == KindTelemetry {
			group.Records = append(group.Records, outRecord{ID: record.ID, Type: record.Type, Time: record.Time, Data: record.Data})
		} else {
			group.Records = append(group.Records, outRecord{Log: record.Line, ID: record.ID})
		}
	}

	payload := struct {
		Batches []outBatch `json:"batches"`
	}{}
	for _, kind := range order {
		payload.Batches = append(payload.Batches, *grouped[kind])
	}

	response, err := s.Client.PostJSON(ctx, "/api/v1/agent/ingest", payload)
	if err != nil {
		s.Status.SetError("cannot reach SEER: " + err.Error())
		log.Printf("cannot reach SEER, will retry: %v", err)
		return outcomeRetry, 0
	}

	switch {
	case response.Status == http.StatusOK:
		s.confirm(batch)
		return outcomeDone, 0

	case response.Status == http.StatusUnauthorized || response.Status == http.StatusForbidden:
		message := fmt.Sprintf("SEER refused the device key (%d): %s", response.Status, detail(response))
		s.Status.SetError(message)
		log.Print(message)
		return outcomeRetry, time.Minute

	case response.Status == http.StatusRequestEntityTooLarge && len(batch) > 1:
		return outcomeSplit, 0

	case response.Status == http.StatusTooManyRequests:
		wait := response.RetryAfter
		if wait == 0 {
			wait = 30 * time.Second
		}
		s.Status.SetError("SEER is rate limiting this device")
		return outcomeRetry, wait

	case response.Status >= 500:
		message := fmt.Sprintf("SEER error %d", response.Status)
		s.Status.SetError(message)
		log.Print(message + ", will retry")
		return outcomeRetry, 0

	default:
		// A request SEER will never accept (e.g. 400). Retrying forever
		// would block every later log, so drop it and say so.
		message := fmt.Sprintf("SEER rejected %d lines (%d): %s", len(batch), response.Status, detail(response))
		s.Status.SetError(message)
		log.Print(message)
		s.confirm(batch)
		return outcomeDone, 0
	}
}

// confirm advances the saved position of every file in the batch.
func (s *Shipper) confirm(batch []Record) {
	lines := 0

	for _, record := range batch {
		if record.Kind == KindTelemetry {
			continue // observations have no file position
		}

		s.State.Ack(record.File, record.Inode, record.End)
		lines++
	}

	s.Status.LinesSent.Add(int64(lines))

	if err := s.State.Save(); err != nil {
		log.Printf("cannot save state: %v", err)
	}
}
