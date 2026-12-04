package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeServer struct {
	*httptest.Server
	mu       sync.Mutex
	received []string
	calls    atomic.Int32
	handler  func(call int, body []byte) (int, string)
}

func newFakeServer(t *testing.T, handler func(call int, body []byte) (int, string)) *fakeServer {
	t.Helper()
	fake := &fakeServer{handler: handler}

	fake.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-SEER-API-Key") != "test-key" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}

		body, _ := io.ReadAll(r.Body)
		call := int(fake.calls.Add(1))
		status, reply := fake.handler(call, body)

		if status == http.StatusOK {
			var payload struct {
				Batches []struct {
					Records []struct{ Log string } `json:"records"`
				} `json:"batches"`
			}
			_ = json.Unmarshal(body, &payload)

			fake.mu.Lock()
			for _, batch := range payload.Batches {
				for _, record := range batch.Records {
					fake.received = append(fake.received, record.Log)
				}
			}
			fake.mu.Unlock()
		}

		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))

	t.Cleanup(fake.Close)
	return fake
}

func (f *fakeServer) lines() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string{}, f.received...)
}

func testShipper(t *testing.T, url string) (*Shipper, chan Record, *State) {
	t.Helper()

	config := &Config{ServerURL: url, APIKey: "test-key"}
	config.applyDefaults()

	client, err := NewClient(config)
	if err != nil {
		t.Fatal(err)
	}

	in := make(chan Record, 100)
	state := LoadState(t.TempDir())

	return &Shipper{
		Client: client, In: in, State: state, Status: NewStatus(),
		BatchSize: 3, Flush: 20 * time.Millisecond,
		MinBackoff: 5 * time.Millisecond, MaxBackoff: 20 * time.Millisecond,
	}, in, state
}

func send(in chan Record, count int) {
	for i := 1; i <= count; i++ {
		in <- Record{Kind: KindLinuxSyslog, Line: "line " + string(rune('0'+i)), ID: "id" + string(rune('0'+i)),
			File: "/var/log/auth.log", Inode: 7, End: int64(i * 10)}
	}
}

func waitFor(t *testing.T, condition func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)

	for time.Now().Before(deadline) {
		if condition() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}

	t.Fatal("condition not met in time")
}

func TestShipperDeliversAndConfirmsPositions(t *testing.T) {
	server := newFakeServer(t, func(int, []byte) (int, string) { return 200, `{"ok":true}` })
	shipper, in, state := testShipper(t, server.URL)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go shipper.Run(ctx)

	send(in, 5)
	waitFor(t, func() bool { return len(server.lines()) == 5 })

	waitFor(t, func() bool {
		position, ok := state.Get("/var/log/auth.log")
		return ok && position.Offset == 50
	})
}

func TestShipperRetriesAfterServerErrorsWithoutLosingLines(t *testing.T) {
	server := newFakeServer(t, func(call int, _ []byte) (int, string) {
		if call <= 3 {
			return 503, "down"
		}
		return 200, `{"ok":true}`
	})
	shipper, in, state := testShipper(t, server.URL)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go shipper.Run(ctx)

	send(in, 3)
	waitFor(t, func() bool { return len(server.lines()) == 3 })

	// The position is confirmed just after the server's answer arrives.
	waitFor(t, func() bool {
		position, _ := state.Get("/var/log/auth.log")
		return position.Offset == 30
	})
}

func TestPositionIsNotConfirmedWhileServerIsDown(t *testing.T) {
	server := newFakeServer(t, func(int, []byte) (int, string) { return 500, "down" })
	shipper, in, state := testShipper(t, server.URL)

	ctx, cancel := context.WithCancel(context.Background())
	go shipper.Run(ctx)

	send(in, 3)
	time.Sleep(200 * time.Millisecond)
	cancel()

	if _, ok := state.Get("/var/log/auth.log"); ok {
		t.Fatal("a position was confirmed although the server never accepted the lines")
	}
}

func TestShipperSplitsBatchesThatAreTooLarge(t *testing.T) {
	server := newFakeServer(t, func(_ int, body []byte) (int, string) {
		if len(body) > 330 {
			return 413, "too large"
		}
		return 200, `{"ok":true}`
	})
	shipper, in, _ := testShipper(t, server.URL)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go shipper.Run(ctx)

	send(in, 3)
	waitFor(t, func() bool { return len(server.lines()) == 3 })
}

func TestRequestsSEERWillNeverAcceptAreDroppedSoLogsKeepFlowing(t *testing.T) {
	server := newFakeServer(t, func(call int, _ []byte) (int, string) {
		if call == 1 {
			return 422, `{"detail":"bad"}`
		}
		return 200, `{"ok":true}`
	})
	shipper, in, _ := testShipper(t, server.URL)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go shipper.Run(ctx)

	send(in, 3) // rejected, dropped
	waitFor(t, func() bool { return server.calls.Load() >= 1 })

	send(in, 3)
	waitFor(t, func() bool { return len(server.lines()) == 3 })
}

func TestRejectedKeyIsReportedAndRetried(t *testing.T) {
	server := newFakeServer(t, func(int, []byte) (int, string) { return 200, "{}" })

	config := &Config{ServerURL: server.URL, APIKey: "wrong-key"}
	config.applyDefaults()
	client, _ := NewClient(config)

	status := NewStatus()
	shipper := &Shipper{Client: client, State: LoadState(t.TempDir()), Status: status}

	outcome, wait := shipper.attempt(context.Background(), []Record{{Kind: KindLinuxSyslog, Line: "x", ID: "1", File: "f", Inode: 1, End: 1}})

	if outcome != outcomeRetry || wait < time.Second {
		t.Fatalf("outcome %v wait %v", outcome, wait)
	}

	if _, _, lastError := status.Snapshot(); lastError == "" {
		t.Fatal("the refusal should be visible in the heartbeat")
	}
}

func TestHeartbeatReportsDeviceName(t *testing.T) {
	server := newFakeServer(t, func(_ int, body []byte) (int, string) {
		var beat Heartbeat
		if err := json.Unmarshal(body, &beat); err != nil || beat.Version != version {
			return 400, "bad heartbeat"
		}
		return 200, `{"ok":true,"device":"web-01"}`
	})

	config := &Config{ServerURL: server.URL, APIKey: "test-key"}
	config.applyDefaults()
	client, _ := NewClient(config)

	name, err := sendHeartbeat(context.Background(), client, NewStatus())
	if err != nil || name != "web-01" {
		t.Fatalf("name %q err %v", name, err)
	}
}

func TestClientNeverFollowsRedirects(t *testing.T) {
	var followed atomic.Bool

	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { followed.Store(true) }))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirector.Close()

	config := &Config{ServerURL: redirector.URL, APIKey: "test-key"}
	config.applyDefaults()
	client, _ := NewClient(config)

	response, err := client.PostJSON(context.Background(), "/x", map[string]string{})
	if err != nil || response.Status != http.StatusFound {
		t.Fatalf("response %+v err %v", response, err)
	}

	if followed.Load() {
		t.Fatal("the device key was sent to a redirect target")
	}
}
