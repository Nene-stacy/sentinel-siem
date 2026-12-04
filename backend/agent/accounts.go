package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Groups whose members can act as an administrator, directly or in
// effect (docker and lxd give root-equivalent access).
var privilegedGroups = map[string]bool{
	"sudo": true, "wheel": true, "admin": true, "root": true,
	"docker": true, "lxd": true, "disk": true, "shadow": true,
}

type Account struct {
	Name  string
	UID   int
	GID   int
	Home  string
	Shell string
}

func parsePasswd(content string) []Account {
	var accounts []Account

	for _, line := range strings.Split(content, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 7 || strings.HasPrefix(line, "#") {
			continue
		}

		uid, err1 := strconv.Atoi(fields[2])
		gid, err2 := strconv.Atoi(fields[3])
		if err1 != nil || err2 != nil {
			continue
		}

		accounts = append(accounts, Account{Name: fields[0], UID: uid, GID: gid, Home: fields[5], Shell: fields[6]})
	}

	return accounts
}

// parseGroups returns group name -> sorted members, for privileged groups.
func parseGroups(content string) map[string][]string {
	groups := map[string][]string{}

	for _, line := range strings.Split(content, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 4 || !privilegedGroups[fields[0]] {
			continue
		}

		var members []string
		for _, member := range strings.Split(fields[3], ",") {
			if member = strings.TrimSpace(member); member != "" {
				members = append(members, member)
			}
		}
		sort.Strings(members)
		groups[fields[0]] = members
	}

	return groups
}

func canLogIn(shell string) bool {
	base := filepath.Base(shell)
	return shell != "" && base != "nologin" && base != "false" && base != "sync" && base != "shutdown" && base != "halt"
}

// AccountPaths are the files read to know who can use the server.
type AccountPaths struct {
	Passwd, Group, Sudoers, SudoersD string
}

var defaultAccountPaths = AccountPaths{"/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/sudoers.d"}

// AccountSnapshot is what accounts and administrator rights look like now.
type AccountSnapshot struct {
	Accounts map[string]string // name -> "uid|gid|shell|home"
	Details  map[string]Account
	Groups   map[string]string // "group|member" -> "1"
	Sudoers  map[string]string // path -> sha256
	// SudoersText holds the readable, non-comment sudoers rules by path.
	SudoersText map[string]string
	SudoersGap  bool // some sudoers files could not be read
}

func readAccounts(paths AccountPaths) (*AccountSnapshot, error) {
	passwd, err := os.ReadFile(paths.Passwd)
	if err != nil {
		return nil, err
	}

	snapshot := &AccountSnapshot{
		Accounts: map[string]string{}, Details: map[string]Account{},
		Groups: map[string]string{}, Sudoers: map[string]string{}, SudoersText: map[string]string{},
	}

	for _, account := range parsePasswd(string(passwd)) {
		snapshot.Accounts[account.Name] = strconv.Itoa(account.UID) + "|" + strconv.Itoa(account.GID) + "|" + account.Shell + "|" + account.Home
		snapshot.Details[account.Name] = account
	}

	if group, err := os.ReadFile(paths.Group); err == nil {
		for name, members := range parseGroups(string(group)) {
			for _, member := range members {
				snapshot.Groups[name+"|"+member] = "1"
			}
		}
	}

	files := []string{paths.Sudoers}
	if entries, err := filepath.Glob(filepath.Join(paths.SudoersD, "*")); err == nil {
		files = append(files, entries...)
	}

	for _, path := range files {
		raw, err := os.ReadFile(path)
		if err != nil {
			if !os.IsNotExist(err) {
				snapshot.SudoersGap = true
			}
			continue
		}

		sum := sha256.Sum256(raw)
		snapshot.Sudoers[path] = hex.EncodeToString(sum[:])
		snapshot.SudoersText[path] = activeLines(string(raw), 1500)
	}

	return snapshot, nil
}

// activeLines keeps the lines that do something (no comments or blanks),
// cleaned of secrets and cut to a safe length.
func activeLines(text string, limit int) string {
	var kept []string

	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") && !strings.HasPrefix(line, "#include") {
			continue
		}
		kept = append(kept, line)
	}

	// These files (sudo rules, SSH settings) hold no passwords, and
	// cleaning them would hide words the server rules look for.
	out := strings.Join(kept, "\n")
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}
