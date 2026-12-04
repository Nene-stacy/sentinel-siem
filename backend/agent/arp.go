package main

import (
	"bufio"
	"os"
	"strconv"
	"strings"
)

type ARPEntry struct {
	IP        string
	MAC       string
	Interface string
	Complete  bool
}

// parseARP reads /proc/net/arp.
func parseARP(content string) map[string]ARPEntry {
	entries := map[string]ARPEntry{}
	scanner := bufio.NewScanner(strings.NewReader(content))
	first := true

	for scanner.Scan() {
		if first {
			first = false
			continue
		}

		fields := strings.Fields(scanner.Text())
		if len(fields) < 6 {
			continue
		}

		flags, err := strconv.ParseUint(strings.TrimPrefix(fields[2], "0x"), 16, 16)
		if err != nil {
			continue
		}

		mac := strings.ToLower(fields[3])

		entries[fields[0]] = ARPEntry{
			IP: fields[0], MAC: mac, Interface: fields[5],
			// 0x2 means the kernel completed the address resolution.
			Complete: flags&0x2 != 0 && mac != "00:00:00:00:00:00",
		}
	}

	return entries
}

// parseGateways returns the default gateway addresses from /proc/net/route.
func parseGateways(content string) map[string]string {
	gateways := map[string]string{}
	scanner := bufio.NewScanner(strings.NewReader(content))
	first := true

	for scanner.Scan() {
		if first {
			first = false
			continue
		}

		fields := strings.Fields(scanner.Text())
		if len(fields) < 4 || fields[1] != "00000000" {
			continue
		}

		flags, err := strconv.ParseUint(fields[3], 16, 16)
		if err != nil || flags&0x2 == 0 { // RTF_GATEWAY
			continue
		}

		ip, _, err := decodeAddress(fields[2] + ":0000")
		if err != nil || ip == "0.0.0.0" {
			continue
		}

		gateways[ip] = fields[0]
	}

	return gateways
}

func readARPAndGateways() (map[string]ARPEntry, map[string]string) {
	arp, _ := os.ReadFile("/proc/net/arp")
	route, _ := os.ReadFile("/proc/net/route")

	return parseARP(string(arp)), parseGateways(string(route))
}
