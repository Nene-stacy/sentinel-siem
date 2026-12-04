package main

import (
	"encoding/binary"
	"net"
	"os"
	"strings"
)

// Session is one logged-in user, from the system's login records.
type Session struct {
	User     string `json:"user"`
	TTY      string `json:"tty"`
	RemoteIP string `json:"remote_ip,omitempty"`
	Host     string `json:"host,omitempty"`
	PID      int    `json:"pid"`
	Since    int64  `json:"since"`
}

const (
	utmpRecordSize = 384 // glibc struct utmp on 64-bit Linux
	utmpUserProc   = 7
)

func cString(raw []byte) string {
	if end := strings.IndexByte(string(raw), 0); end >= 0 {
		raw = raw[:end]
	}
	return string(raw)
}

// parseUtmp reads the binary login records (/var/run/utmp).
func parseUtmp(content []byte) []Session {
	var sessions []Session

	for offset := 0; offset+utmpRecordSize <= len(content); offset += utmpRecordSize {
		record := content[offset : offset+utmpRecordSize]

		if int16(binary.LittleEndian.Uint16(record[0:2])) != utmpUserProc {
			continue
		}

		user := cString(record[44:76])
		if user == "" {
			continue
		}

		session := Session{
			User:  user,
			TTY:   cString(record[8:40]),
			Host:  cString(record[76:332]),
			PID:   int(int32(binary.LittleEndian.Uint32(record[4:8]))),
			Since: int64(int32(binary.LittleEndian.Uint32(record[340:344]))),
		}

		if ip := net.ParseIP(session.Host); ip != nil {
			session.RemoteIP = ip.String()
		} else if addr := utmpAddress(record[348:364]); addr != "" {
			session.RemoteIP = addr
		}

		sessions = append(sessions, session)
	}

	return sessions
}

// utmpAddress decodes the 16-byte address field; it holds an IPv4
// address in the first four bytes, or a full IPv6 address.
func utmpAddress(raw []byte) string {
	allZero := func(b []byte) bool {
		for _, v := range b {
			if v != 0 {
				return false
			}
		}
		return true
	}

	switch {
	case allZero(raw):
		return ""
	case allZero(raw[4:]):
		return net.IP(raw[:4]).String()
	default:
		return net.IP(raw).String()
	}
}

func readSessions() ([]Session, error) {
	for _, path := range []string{"/var/run/utmp", "/run/utmp"} {
		if content, err := os.ReadFile(path); err == nil {
			return parseUtmp(content), nil
		}
	}

	return nil, os.ErrNotExist
}
