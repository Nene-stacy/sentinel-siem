package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
)

// Socket is one row of the kernel's socket tables (/proc/net/tcp etc.).
type Socket struct {
	Proto      string // tcp, tcp6, udp, udp6
	LocalIP    string
	LocalPort  int
	RemoteIP   string
	RemotePort int
	State      int // TCP state number; 0x0A listen, 0x01 established, 0x02 syn sent
	UID        int
	Inode      uint64
}

const (
	stateEstablished = 0x01
	stateSynSent     = 0x02
	stateListen      = 0x0A
	stateUDPBound    = 0x07
)

func (s Socket) IsListener() bool {
	if strings.HasPrefix(s.Proto, "tcp") {
		return s.State == stateListen
	}
	// An unconnected UDP socket bound to a port is how UDP "listens".
	return s.State == stateUDPBound && s.LocalPort != 0
}

// decodeAddress reads "0100007F:0035" (IPv4) or the 32-digit IPv6 form.
// The kernel prints each 32-bit word in the machine's byte order, which
// is little-endian on every platform SEER supports.
func decodeAddress(field string) (string, int, error) {
	host, portHex, ok := strings.Cut(field, ":")
	if !ok {
		return "", 0, fmt.Errorf("bad address %q", field)
	}

	port, err := strconv.ParseUint(portHex, 16, 16)
	if err != nil {
		return "", 0, err
	}

	raw, err := hex.DecodeString(host)
	if err != nil {
		return "", 0, err
	}

	switch len(raw) {
	case 4:
		return net.IPv4(raw[3], raw[2], raw[1], raw[0]).String(), int(port), nil
	case 16:
		ip := make(net.IP, 16)
		for word := 0; word < 4; word++ {
			for b := 0; b < 4; b++ {
				ip[word*4+b] = raw[word*4+3-b]
			}
		}
		return ip.String(), int(port), nil
	}

	return "", 0, fmt.Errorf("bad address length %q", field)
}

func parseSocketTable(proto string, file *os.File) ([]Socket, error) {
	return parseSocketLines(proto, bufio.NewScanner(file))
}

func parseSocketLines(proto string, scanner *bufio.Scanner) ([]Socket, error) {
	var sockets []Socket
	first := true

	for scanner.Scan() {
		if first { // header
			first = false
			continue
		}

		fields := strings.Fields(scanner.Text())
		if len(fields) < 10 {
			continue
		}

		localIP, localPort, err := decodeAddress(fields[1])
		if err != nil {
			continue
		}

		remoteIP, remotePort, err := decodeAddress(fields[2])
		if err != nil {
			continue
		}

		state, err := strconv.ParseUint(fields[3], 16, 8)
		if err != nil {
			continue
		}

		uid, _ := strconv.Atoi(fields[7])
		inode, _ := strconv.ParseUint(fields[9], 10, 64)

		sockets = append(sockets, Socket{
			Proto: proto, LocalIP: localIP, LocalPort: localPort,
			RemoteIP: remoteIP, RemotePort: remotePort,
			State: int(state), UID: uid, Inode: inode,
		})
	}

	return sockets, scanner.Err()
}

var procNetTables = []struct{ proto, path string }{
	{"tcp", "/proc/net/tcp"},
	{"tcp6", "/proc/net/tcp6"},
	{"udp", "/proc/net/udp"},
	{"udp6", "/proc/net/udp6"},
}

// readSockets reads every socket table the system has. Missing IPv6
// tables are normal and ignored.
func readSockets() ([]Socket, error) {
	var all []Socket
	read := 0

	for _, table := range procNetTables {
		file, err := os.Open(table.path)
		if err != nil {
			continue
		}

		sockets, err := parseSocketTable(table.proto, file)
		file.Close()

		if err != nil {
			continue
		}

		read++
		all = append(all, sockets...)
	}

	if read == 0 {
		return nil, fmt.Errorf("cannot read /proc/net socket tables")
	}

	return all, nil
}
