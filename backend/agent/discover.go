package main

import (
	"context"
	"log"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

const maxTailers = 30

// Where Linux systems and web servers usually write their logs.
var autoDetect = []Source{
	{KindLinuxSyslog, "/var/log/auth.log"}, // Debian, Ubuntu
	{KindLinuxSyslog, "/var/log/secure"},   // RHEL, Rocky, Alma, Fedora
	{KindWebAccess, "/var/log/nginx/access.log"},
	{KindWebAccess, "/var/log/apache2/access.log"},
	{KindWebAccess, "/var/log/httpd/access_log"},
}

// Per-site logs, e.g. /var/log/nginx/shop.example.com.access.log.
var autoDetectPatterns = []Source{
	{KindWebAccess, "/var/log/nginx/*access*.log"},
	{KindWebAccess, "/var/log/apache2/*access*.log"},
	{KindWebAccess, "/var/log/httpd/*access*_log"},
}

// Supervisor starts one tailer per log file and keeps looking for new
// ones, so installing a web server later needs no change.
type Supervisor struct {
	Config *Config
	State  *State
	Status *Status
	Out    chan<- Record

	mu      sync.Mutex
	started map[string]bool
	wg      sync.WaitGroup
}

func (s *Supervisor) candidates() []Source {
	if len(s.Config.Sources) > 0 {
		return s.Config.Sources
	}

	found := append([]Source{}, autoDetect...)

	for _, pattern := range autoDetectPatterns {
		matches, _ := filepath.Glob(pattern.Path)
		sort.Strings(matches)

		for _, match := range matches {
			found = append(found, Source{pattern.Kind, match})
		}
	}

	return found
}

func (s *Supervisor) scan(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.started == nil {
		s.started = map[string]bool{}
	}

	explicit := len(s.Config.Sources) > 0

	for _, source := range s.candidates() {
		if s.started[source.Path] || len(s.started) >= maxTailers {
			continue
		}

		// Automatic detection only follows files that exist; explicit
		// sources are followed even before they appear.
		if !explicit && !fileExists(source.Path) {
			continue
		}

		s.started[source.Path] = true
		s.Status.Watch(source.Kind, source.Path)
		log.Printf("watching %s (%s)", source.Path, source.Kind)

		tailer := &Tailer{
			Kind: source.Kind, Path: source.Path, State: s.State,
			Out: s.Out, Status: s.Status,
			FromBeginning: s.Config.FromBeginning,
			MaxLineBytes:  s.Config.MaxLineBytes,
		}

		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			tailer.Run(ctx)
		}()
	}
}

func (s *Supervisor) Run(ctx context.Context) {
	s.scan(ctx)

	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			s.wg.Wait()
			return
		case <-ticker.C:
			s.scan(ctx)
		}
	}
}
