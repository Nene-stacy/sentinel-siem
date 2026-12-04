package main

import (
	"crypto/sha1"
	"encoding/hex"
	"strconv"
	"time"
)

type rateWindow struct {
	start time.Time
	count int
}

// emitObservation queues one observation without ever blocking the
// sensor. It returns false when the observation was dropped (rate cap or
// full queue); drops are counted and shown in SEER.
func emitObservation(out chan<- Record, status *Status, window *rateWindow, now time.Time, kind, key string, data map[string]any) bool {
	if now.Sub(window.start) >= time.Minute {
		window.start, window.count = now, 0
	}

	if window.count >= maxPerMinute {
		status.TelemetryDropped.Add(1)
		return false
	}

	sum := sha1.Sum([]byte(kind + "|" + key + "|" + strconv.FormatInt(now.UnixNano(), 10)))
	record := Record{
		Kind: KindTelemetry, Type: kind, Data: data,
		ID:   "t:" + hex.EncodeToString(sum[:8]),
		Time: now.UTC().Format(time.RFC3339),
	}

	select {
	case out <- record:
		window.count++
		return true
	default:
		status.TelemetryDropped.Add(1)
		return false
	}
}
