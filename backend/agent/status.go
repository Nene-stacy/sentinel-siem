package main

import (
	"sort"
	"sync"
	"sync/atomic"
)

// Status is what the agent reports about itself in each heartbeat.
type Status struct {
	LinesSent atomic.Int64
	// Observations discarded because SEER was slow or unreachable.
	TelemetryDropped atomic.Int64

	mu         sync.Mutex
	watching   map[string]string // path -> kind
	unreadable map[string]string // path -> reason
	lastError  string

	listeners   []Listener
	attribution string
	sessions    []Session
	coverage    map[string]string
	response    ResponseStatus
}

// ResponseStatus is what the response helper reports, for the heartbeat.
type ResponseStatus struct {
	Ready          bool   `json:"ready"`
	ActiveBlocks   int    `json:"active_blocks"`
	LockedAccounts int    `json:"locked_accounts"`
	Message        string `json:"message,omitempty"`
}

func (s *Status) SetResponse(response ResponseStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.response = response
}

func (s *Status) Response() ResponseStatus {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.response
}

// SetSessions stores who is logged in, for the heartbeat.
func (s *Status) SetSessions(sessions []Session) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.sessions = sessions
}

// SetCoverage records how much of a monitored area the agent can really
// see ("full" or "partial: reason"), so a gap is never silent.
func (s *Status) SetCoverage(area, level string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.coverage == nil {
		s.coverage = map[string]string{}
	}
	s.coverage[area] = level
}

func (s *Status) Activity() ([]Session, map[string]string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	coverage := make(map[string]string, len(s.coverage))
	for area, level := range s.coverage {
		coverage[area] = level
	}
	return append([]Session(nil), s.sessions...), coverage
}

// Listener is one open port, as reported in heartbeats.
type Listener struct {
	Proto   string `json:"proto"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	User    string `json:"user,omitempty"`
	Process string `json:"process,omitempty"`
}

func (s *Status) SetNetwork(listeners []Listener, attribution string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.listeners = listeners
	s.attribution = attribution
}

func (s *Status) Network() ([]Listener, string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return append([]Listener(nil), s.listeners...), s.attribution
}

func NewStatus() *Status {
	return &Status{watching: map[string]string{}, unreadable: map[string]string{}}
}

func (s *Status) Watch(kind, path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.watching[path] = kind
}

func (s *Status) SetUnreadable(path string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.unreadable[path] = err.Error()
}

func (s *Status) ClearUnreadable(path string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.unreadable, path)
}

func (s *Status) SetError(message string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if len(message) > 300 {
		message = message[:300]
	}
	s.lastError = message
}

func (s *Status) ClearError() { s.SetError("") }

func (s *Status) Snapshot() (watching []WatchedFile, unreadable []string, lastError string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for path, kind := range s.watching {
		watching = append(watching, WatchedFile{Kind: kind, Path: path})
	}
	sort.Slice(watching, func(i, j int) bool { return watching[i].Path < watching[j].Path })

	for path := range s.unreadable {
		unreadable = append(unreadable, path)
	}
	sort.Strings(unreadable)

	return watching, unreadable, s.lastError
}
