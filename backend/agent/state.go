package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
)

// FilePosition is how far into a log file SEER has confirmed receipt.
type FilePosition struct {
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

// State remembers confirmed positions, so a restart neither re-sends
// old logs nor skips new ones. Positions only advance after the server
// has accepted the lines.
type State struct {
	mu    sync.Mutex
	path  string
	dirty bool
	Files map[string]FilePosition `json:"files"`

	// What the network sensor has already seen, so a restart does not
	// report every existing service as new.
	Listeners   map[string]bool   `json:"listeners"`
	ListenersOK bool              `json:"listeners_initialised"`
	Gateways    map[string]string `json:"gateways"`

	// What the host looked like last time: accounts, SSH keys, scheduled
	// jobs, watched files. See Diff.
	Baselines map[string]map[string]string `json:"baselines"`
}

const maxKnownListeners = 2000

func LoadState(dir string) *State {
	state := &State{
		path: filepath.Join(dir, "state.json"), Files: map[string]FilePosition{},
		Listeners: map[string]bool{}, Gateways: map[string]string{},
		Baselines: map[string]map[string]string{},
	}

	raw, err := os.ReadFile(state.path)
	if err != nil {
		return state
	}

	// A damaged state file is not fatal: start from the end of each log.
	if json.Unmarshal(raw, state) != nil || state.Files == nil {
		state.Files = map[string]FilePosition{}
	}
	if state.Listeners == nil {
		state.Listeners = map[string]bool{}
	}
	if state.Gateways == nil {
		state.Gateways = map[string]string{}
	}
	if state.Baselines == nil {
		state.Baselines = map[string]map[string]string{}
	}

	return state
}

func (s *State) Get(path string) (FilePosition, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	position, ok := s.Files[path]
	return position, ok
}

// Ack records that everything up to offset was accepted by the server.
func (s *State) Ack(path string, inode uint64, offset int64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	current, ok := s.Files[path]

	if ok && current.Inode == inode && current.Offset >= offset {
		return
	}

	s.Files[path] = FilePosition{Inode: inode, Offset: offset}
	s.dirty = true
}

// Reset sets a position unconditionally (new file, or a truncated one).
func (s *State) Reset(path string, inode uint64, offset int64) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.Files[path] = FilePosition{Inode: inode, Offset: offset}
	s.dirty = true
}

// Save writes the file atomically; it is a no-op when nothing changed.
func (s *State) Save() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.dirty {
		return nil
	}

	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}

	temp := s.path + ".tmp"

	if err := os.WriteFile(temp, raw, 0o640); err != nil {
		return err
	}

	if err := os.Rename(temp, s.path); err != nil {
		return err
	}

	s.dirty = false
	return nil
}

// LearnListeners records listeners as known and returns the new ones.
// The very first call only learns: services that were already running
// when the agent was installed are not "new".
func (s *State) LearnListeners(keys []string) (fresh []string, firstRun bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	firstRun = !s.ListenersOK

	for _, key := range keys {
		if s.Listeners[key] {
			continue
		}
		if len(s.Listeners) >= maxKnownListeners {
			break
		}
		s.Listeners[key] = true
		s.dirty = true
		if !firstRun {
			fresh = append(fresh, key)
		}
	}

	if firstRun {
		s.ListenersOK = true
		s.dirty = true
	}

	return fresh, firstRun
}

// Gateway returns the last known hardware address of a gateway.
func (s *State) Gateway(ip string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	mac, ok := s.Gateways[ip]
	return mac, ok
}

func (s *State) SetGateway(ip, mac string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.Gateways[ip] != mac {
		s.Gateways[ip] = mac
		s.dirty = true
	}
}

const maxBaselineEntries = 60000

// Diff compares the current picture of something (the accounts on the
// server, the SSH keys, watched files ...) with what was seen last time,
// remembers the new picture, and says what changed. The first time a
// baseline is seen it only learns: whatever was already there when the
// agent was installed is not reported as new.
func (s *State) Diff(name string, current map[string]string) (added, changed, removed []string, first bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.Baselines == nil {
		s.Baselines = map[string]map[string]string{}
	}

	previous, known := s.Baselines[name]
	first = !known

	if len(current) > maxBaselineEntries {
		trimmed := make(map[string]string, maxBaselineEntries)
		for key, value := range current {
			if len(trimmed) >= maxBaselineEntries {
				break
			}
			trimmed[key] = value
		}
		current = trimmed
	}

	if !first {
		for key, value := range current {
			old, existed := previous[key]
			switch {
			case !existed:
				added = append(added, key)
			case old != value:
				changed = append(changed, key)
			}
		}
		for key := range previous {
			if _, still := current[key]; !still {
				removed = append(removed, key)
			}
		}
	}

	same := !first && len(added) == 0 && len(changed) == 0 && len(removed) == 0
	if !same {
		copied := make(map[string]string, len(current))
		for key, value := range current {
			copied[key] = value
		}
		s.Baselines[name] = copied
		s.dirty = true
	}

	return added, changed, removed, first
}

// Baseline returns a copy of a remembered picture (empty if none).
func (s *State) Baseline(name string) map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()

	copied := make(map[string]string, len(s.Baselines[name]))
	for key, value := range s.Baselines[name] {
		copied[key] = value
	}
	return copied
}
