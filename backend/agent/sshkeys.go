package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
)

var sshKeyTypes = map[string]bool{
	"ssh-rsa": true, "ssh-ed25519": true, "ssh-dss": true,
	"ecdsa-sha2-nistp256": true, "ecdsa-sha2-nistp384": true, "ecdsa-sha2-nistp521": true,
	"sk-ssh-ed25519@openssh.com": true, "sk-ecdsa-sha2-nistp256@openssh.com": true,
}

// AuthorizedKey is one line of an authorized_keys file. The key itself
// is never kept or sent, only its fingerprint.
type AuthorizedKey struct {
	Type        string
	Fingerprint string
	Options     string
	Comment     string
}

func parseAuthorizedKeys(content string) []AuthorizedKey {
	var keys []AuthorizedKey
	scanner := bufio.NewScanner(strings.NewReader(content))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		fields := splitKeyLine(line)

		for index, field := range fields {
			if !sshKeyTypes[field] || index+1 >= len(fields) {
				continue
			}

			blob, err := base64.StdEncoding.DecodeString(fields[index+1])
			if err != nil {
				break
			}

			sum := sha256.Sum256(blob)
			key := AuthorizedKey{
				Type:        field,
				Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
				Options:     redactCommandLine(strings.Join(fields[:index], " ")),
				Comment:     strings.Join(fields[index+2:], " "),
			}

			if len(key.Options) > 200 {
				key.Options = key.Options[:200]
			}
			if len(key.Comment) > 100 {
				key.Comment = key.Comment[:100]
			}

			keys = append(keys, key)
			break
		}
	}

	return keys
}

// splitKeyLine splits on spaces but keeps quoted options together
// (command="..." may contain spaces).
func splitKeyLine(line string) []string {
	var fields []string
	var current strings.Builder
	quoted := false

	for _, char := range line {
		switch {
		case char == '"':
			quoted = !quoted
			current.WriteRune(char)
		case (char == ' ' || char == '\t') && !quoted:
			if current.Len() > 0 {
				fields = append(fields, current.String())
				current.Reset()
			}
		default:
			current.WriteRune(char)
		}
	}

	if current.Len() > 0 {
		fields = append(fields, current.String())
	}

	return fields
}

// KeyScan is every authorized key found on the server.
type KeyScan struct {
	Keys       map[string]string // "user|path|fingerprint" -> "type|options|comment"
	Unreadable []string
	Checked    int
}

// scanAuthorizedKeys reads each login-capable account's key files.
func scanAuthorizedKeys(accounts map[string]Account) KeyScan {
	scan := KeyScan{Keys: map[string]string{}}

	for name, account := range accounts {
		if !canLogIn(account.Shell) || account.Home == "" || account.Home == "/" {
			continue
		}

		for _, file := range []string{"authorized_keys", "authorized_keys2"} {
			path := filepath.Join(account.Home, ".ssh", file)
			raw, err := os.ReadFile(path)

			if err != nil {
				if os.IsPermission(err) {
					scan.Unreadable = append(scan.Unreadable, path)
				}
				continue
			}

			scan.Checked++

			for _, key := range parseAuthorizedKeys(string(raw)) {
				scan.Keys[name+"|"+path+"|"+key.Fingerprint] = key.Type + "|" + key.Options + "|" + key.Comment
			}
		}
	}

	return scan
}
