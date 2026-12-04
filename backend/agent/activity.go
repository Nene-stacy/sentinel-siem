package main

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ActivitySensor watches what people and programs do on the server:
// logins, accounts and administrator rights, SSH keys, scheduled jobs,
// startup files and key configuration files. It reports facts only; SEER
// decides what is suspicious.
type ActivitySensor struct {
	Out    chan<- Record
	State  *State
	Status *Status
	Now    func() time.Time

	// Replaceable in tests.
	Paths    AccountPaths
	Sessions func() ([]Session, error)
	Specs    func(homes []string) []WatchSpec
	ExtraWeb []string

	watcher *FileWatcher
	window  rateWindow
	last    map[string]time.Time
}

func NewActivitySensor(out chan<- Record, state *State, status *Status, extraWeb []string) *ActivitySensor {
	return &ActivitySensor{
		Out: out, State: state, Status: status, Now: time.Now,
		Paths: defaultAccountPaths, Sessions: readSessions,
		Specs:   func(homes []string) []WatchSpec { return defaultSpecs(homes, extraWeb) },
		watcher: NewFileWatcher(), last: map[string]time.Time{},
	}
}

func (a *ActivitySensor) Run(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for {
		a.Scan()

		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// due says whether a part of the scan should run now.
func (a *ActivitySensor) due(name string, every time.Duration) bool {
	now := a.Now()
	if last, ok := a.last[name]; ok && now.Sub(last) < every {
		return false
	}
	a.last[name] = now
	return true
}

func (a *ActivitySensor) emit(kind, key string, data map[string]any) {
	emitObservation(a.Out, a.Status, &a.window, a.Now(), kind, key, data)
}

// Scan runs whichever checks are due.
func (a *ActivitySensor) Scan() {
	if a.due("sessions", 10*time.Second) {
		a.scanSessions()
	}

	if a.due("accounts", 30*time.Second) {
		a.scanAccounts()
	}

	if a.due("web", 5*time.Minute) {
		a.scanFiles(true)
	}

	if a.due("files", 30*time.Second) {
		a.scanFiles(false)
	}
}

func (a *ActivitySensor) scanSessions() {
	sessions, err := a.Sessions()
	if err != nil {
		a.Status.SetCoverage("sessions", "unavailable: no login records found (utmp)")
		return
	}

	a.Status.SetCoverage("sessions", "full")

	current := map[string]string{}
	byKey := map[string]Session{}

	for _, session := range sessions {
		key := fmt.Sprintf("%s|%s|%d|%d", session.User, session.TTY, session.PID, session.Since)
		current[key] = session.RemoteIP
		byKey[key] = session
	}

	previous := a.State.Baseline("sessions")
	added, _, removed, _ := a.State.Diff("sessions", current)

	for _, key := range added {
		session := byKey[key]
		a.emit("login_session", key, map[string]any{
			"state": "opened", "user": session.User, "tty": session.TTY,
			"remote_ip": session.RemoteIP, "host": session.Host, "pid": session.PID,
			"login_time": time.Unix(session.Since, 0).UTC().Format(time.RFC3339),
		})
	}

	for _, key := range removed {
		parts := strings.Split(key, "|")
		if len(parts) < 4 {
			continue
		}
		a.emit("login_session", key, map[string]any{
			"state": "closed", "user": parts[0], "tty": parts[1], "remote_ip": previous[key],
		})
	}

	list := make([]Session, 0, len(sessions))
	list = append(list, sessions...)
	sort.Slice(list, func(i, j int) bool { return list[i].Since < list[j].Since })
	a.Status.SetSessions(list)
}

func (a *ActivitySensor) scanAccounts() {
	snapshot, err := readAccounts(a.Paths)
	if err != nil {
		a.Status.SetCoverage("accounts", "unavailable: cannot read "+a.Paths.Passwd)
		return
	}

	if snapshot.SudoersGap {
		a.Status.SetCoverage("sudoers", "partial: cannot read the sudo rules (enable full visibility in the installer)")
	} else {
		a.Status.SetCoverage("sudoers", "full")
	}
	a.Status.SetCoverage("accounts", "full")

	oldAccounts := a.State.Baseline("accounts")
	added, changed, removed, _ := a.State.Diff("accounts", snapshot.Accounts)

	describe := func(name string) map[string]any {
		account := snapshot.Details[name]
		return map[string]any{
			"user": name, "uid": account.UID, "gid": account.GID,
			"shell": account.Shell, "home": account.Home, "can_log_in": canLogIn(account.Shell),
		}
	}

	for _, name := range added {
		data := describe(name)
		data["change"] = "user_added"
		if snapshot.Details[name].UID == 0 {
			data["change"] = "root_account_added"
		}
		a.emit("account_change", "add|"+name, data)
	}

	for _, name := range changed {
		data := describe(name)
		old := strings.Split(oldAccounts[name], "|")
		now := strings.Split(snapshot.Accounts[name], "|")

		switch {
		case len(old) >= 3 && len(now) >= 3 && old[0] != "0" && now[0] == "0":
			data["change"] = "root_account_added" // an account became uid 0
		case len(old) >= 3 && len(now) >= 3 && !canLogIn(old[2]) && canLogIn(now[2]):
			data["change"] = "shell_enabled"
			data["old_shell"] = old[2]
		default:
			data["change"] = "account_modified"
		}

		a.emit("account_change", "mod|"+name+"|"+snapshot.Accounts[name], data)
	}

	for _, name := range removed {
		a.emit("account_change", "del|"+name, map[string]any{"change": "user_removed", "user": name})
	}

	groupAdded, _, groupRemoved, _ := a.State.Diff("groups", snapshot.Groups)

	for _, key := range groupAdded {
		group, member, _ := strings.Cut(key, "|")
		a.emit("account_change", "grp+"+key, map[string]any{"change": "admin_group_member_added", "group": group, "user": member})
	}
	for _, key := range groupRemoved {
		group, member, _ := strings.Cut(key, "|")
		a.emit("account_change", "grp-"+key, map[string]any{"change": "admin_group_member_removed", "group": group, "user": member})
	}

	sudoAdded, sudoChanged, sudoRemoved, _ := a.State.Diff("sudoers", snapshot.Sudoers)

	for _, path := range append(sudoAdded, sudoChanged...) {
		a.emit("account_change", "sudo|"+path+"|"+snapshot.Sudoers[path], map[string]any{
			"change": "sudoers_changed", "path": path, "rules": snapshot.SudoersText[path],
			"sha256": snapshot.Sudoers[path],
		})
	}
	for _, path := range sudoRemoved {
		a.emit("account_change", "sudo-|"+path, map[string]any{"change": "sudoers_removed", "path": path})
	}

	a.scanKeys(snapshot)
}

func (a *ActivitySensor) scanKeys(snapshot *AccountSnapshot) {
	scan := scanAuthorizedKeys(snapshot.Details)

	switch {
	case len(scan.Unreadable) > 0:
		a.Status.SetCoverage("ssh_keys", fmt.Sprintf("partial: %d key files unreadable (enable full visibility in the installer)", len(scan.Unreadable)))
	default:
		a.Status.SetCoverage("ssh_keys", "full")
	}

	old := a.State.Baseline("ssh_keys")
	added, _, removed, _ := a.State.Diff("ssh_keys", scan.Keys)

	parse := func(key, value string) map[string]any {
		parts := strings.SplitN(key, "|", 3)
		fields := strings.SplitN(value, "|", 3)
		for len(parts) < 3 {
			parts = append(parts, "")
		}
		for len(fields) < 3 {
			fields = append(fields, "")
		}
		return map[string]any{
			"user": parts[0], "path": parts[1], "fingerprint": parts[2],
			"key_type": fields[0], "options": fields[1], "comment": fields[2],
		}
	}

	for _, key := range added {
		data := parse(key, scan.Keys[key])
		data["change"] = "key_added"
		a.emit("ssh_key_change", key, data)
	}
	for _, key := range removed {
		data := parse(key, old[key])
		data["change"] = "key_removed"
		a.emit("ssh_key_change", key, data)
	}
}

func (a *ActivitySensor) scanFiles(web bool) {
	accounts, err := readAccounts(a.Paths)
	if err != nil {
		return
	}

	var homes []string
	for _, account := range accounts.Details {
		if canLogIn(account.Shell) && account.Home != "" && account.Home != "/" {
			homes = append(homes, account.Home)
		}
	}
	sort.Strings(homes)

	gaps, truncated := 0, false

	for _, spec := range a.Specs(homes) {
		if (spec.Kind == "web") != web {
			continue
		}

		files, specGaps, specTruncated := a.watcher.Collect(spec)
		gaps += specGaps
		truncated = truncated || specTruncated

		current := make(map[string]string, len(files))
		for path, facts := range files {
			current[path] = facts.fingerprint()
		}

		name := "files:" + spec.Category
		old := a.State.Baseline(name)
		added, changed, removed, _ := a.State.Diff(name, current)

		observation := "file_integrity_change"
		if spec.Kind == "persistence" {
			observation = "persistence_change"
		}

		report := func(path, change string) {
			facts := files[path]
			data := map[string]any{
				"category": spec.Category, "change": change, "path": path,
				"sha256": facts.SHA, "size": facts.Size, "mode": facts.Mode,
				"owner": facts.Owner, "modified": facts.modifiedAt(),
			}

			if previous := old[path]; previous != "" {
				data["old_sha256"], _, _ = strings.Cut(previous, "|")
			}

			if spec.Snippet && change != "removed" {
				text, binary := excerpt(path, spec.Category == "sshd")
				if binary {
					data["binary"] = true
				} else if text != "" {
					data["snippet"] = text
				}
			}

			a.emit(observation, change+"|"+path+"|"+facts.SHA, data)
		}

		for _, path := range added {
			report(path, "added")
		}
		for _, path := range changed {
			report(path, "modified")
		}

		if spec.Kind != "web" {
			for _, path := range removed {
				a.emit(observation, "removed|"+path, map[string]any{
					"category": spec.Category, "change": "removed", "path": path,
				})
			}
		}
	}

	area := "files"
	if web {
		area = "web_files"
	}

	switch {
	case truncated:
		a.Status.SetCoverage(area, "partial: too many files, only the first "+strconv.Itoa(maxFilesPerWatch)+" per group are watched")
	case gaps > 0:
		a.Status.SetCoverage(area, fmt.Sprintf("partial: %d files or folders unreadable (enable full visibility in the installer)", gaps))
	default:
		a.Status.SetCoverage(area, "full")
	}
}
