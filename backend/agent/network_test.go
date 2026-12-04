package main

import (
	"bufio"
	"strings"
	"testing"
	"time"
)

const tcpFixture = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   999        0 1002 1 0 100 0 0 10 0
   2: 0A00020F:A1B2 9C21C72D:115C 01 00000000:00000000 00:00000000 00000000  1000        0 2001 1 0 100 0 0 10 0
   3: 0A00020F:A1B3 6C63C7B9:115C 02 00000000:00000000 00:00000000 00000000  1000        0 2002 1 0 100 0 0 10 0
   4: 0A00020F:0016 0B00020A:C000 01 00000000:00000000 00:00000000 00000000     0        0 2003 1 0 100 0 0 10 0
   5: 0A00020F:A1B4 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 2004 1 0 100 0 0 10 0
`

func TestDecodeAddress(t *testing.T) {
	ip, port, err := decodeAddress("0100007F:0CEA")
	if err != nil || ip != "127.0.0.1" || port != 3306 {
		t.Fatalf("got %s %d %v", ip, port, err)
	}

	ip, port, err = decodeAddress("9C21C72D:115C")
	if err != nil || ip != "45.199.33.156" || port != 4444 {
		t.Fatalf("got %s %d %v", ip, port, err)
	}

	// ::1 as the kernel prints it
	ip, _, err = decodeAddress("00000000000000000000000001000000:0050")
	if err != nil || ip != "::1" {
		t.Fatalf("got %s %v", ip, err)
	}

	if _, _, err = decodeAddress("garbage"); err == nil {
		t.Fatal("expected error")
	}
}

func TestParseSocketTable(t *testing.T) {
	sockets, err := parseSocketLines("tcp", bufio.NewScanner(strings.NewReader(tcpFixture)))
	if err != nil || len(sockets) != 6 {
		t.Fatalf("got %d sockets, err %v", len(sockets), err)
	}

	if !sockets[0].IsListener() || sockets[0].LocalPort != 22 || sockets[0].LocalIP != "0.0.0.0" {
		t.Fatalf("bad listener %+v", sockets[0])
	}
	if sockets[2].IsListener() || sockets[2].State != stateEstablished || sockets[2].UID != 1000 || sockets[2].Inode != 2001 {
		t.Fatalf("bad connection %+v", sockets[2])
	}
}

func TestRedactCommandLine(t *testing.T) {
	cases := map[string]string{
		"mysql --password=hunter2 -u root":                 "hunter2",
		"curl -H Authorization: Bearer abc123def http://x": "abc123def",
		"app token=sekret123 run":                          "sekret123",
		"psql postgres://admin:p4ss@db/app":                "p4ss",
	}

	for input, secret := range cases {
		out := redactCommandLine(input)
		if strings.Contains(out, secret) {
			t.Errorf("secret %q leaked: %q", secret, out)
		}
	}

	if got := redactCommandLine("svc ALL=(ALL) NOPASSWD: ALL"); !strings.Contains(got, "NOPASSWD: ALL") {
		t.Errorf("harmless word was cleaned: %q", got)
	}

	if len(redactCommandLine(strings.Repeat("a", 1000))) > 310 {
		t.Error("long command line not truncated")
	}
}

func TestParseARPAndGateways(t *testing.T) {
	arp := parseARP("IP address       HW type     Flags       HW address            Mask     Device\n" +
		"192.0.2.1        0x1         0x2         AA:BB:CC:00:11:22     *        eth0\n" +
		"192.0.2.9        0x1         0x0         00:00:00:00:00:00     *        eth0\n")

	if !arp["192.0.2.1"].Complete || arp["192.0.2.1"].MAC != "aa:bb:cc:00:11:22" {
		t.Fatalf("bad entry %+v", arp["192.0.2.1"])
	}
	if arp["192.0.2.9"].Complete {
		t.Fatal("incomplete entry reported complete")
	}

	gateways := parseGateways("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" +
		"eth0\t00000000\t010200C0\t0003\t0\t0\t0\t00000000\t0\t0\t0\n" +
		"eth0\t000200C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0\n")

	if len(gateways) != 1 || gateways["192.0.2.1"] != "eth0" {
		t.Fatalf("gateways %v", gateways)
	}
}

type sensorHarness struct {
	sensor  *NetworkSensor
	out     chan Record
	sockets []Socket
	arp     map[string]ARPEntry
	now     time.Time
}

func newHarness(t *testing.T) *sensorHarness {
	t.Helper()

	h := &sensorHarness{out: make(chan Record, 500), now: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)}
	h.arp = map[string]ARPEntry{"192.0.2.1": {IP: "192.0.2.1", MAC: "aa:bb:cc:00:11:22", Interface: "eth0", Complete: true}}

	sensor := NewNetworkSensor(h.out, LoadState(t.TempDir()), NewStatus(), time.Second)
	sensor.Sockets = func() ([]Socket, error) { return h.sockets, nil }
	sensor.Owners = func(w map[uint64]bool) (map[uint64]ProcInfo, bool) {
		return map[uint64]ProcInfo{
			2001: {PID: 77, Name: "bash", Exe: "/usr/bin/bash", Cmdline: "bash -i"},
			1001: {PID: 5, Name: "sshd", Exe: "/usr/sbin/sshd"},
		}, true
	}
	sensor.ARP = func() (map[string]ARPEntry, map[string]string) {
		return h.arp, map[string]string{"192.0.2.1": "eth0"}
	}
	sensor.Now = func() time.Time { return h.now }
	h.sensor = sensor

	return h
}

func (h *sensorHarness) drain() []Record {
	var records []Record
	for {
		select {
		case record := <-h.out:
			records = append(records, record)
		default:
			return records
		}
	}
}

func TestSensorLearnsExistingListenersSilentlyThenReportsNewOnes(t *testing.T) {
	h := newHarness(t)
	h.sockets = []Socket{{Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 22, State: stateListen, Inode: 1001}}

	h.sensor.Scan()
	if got := h.drain(); len(got) != 0 {
		t.Fatalf("existing listener reported: %+v", got)
	}

	h.sockets = append(h.sockets, Socket{Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 4444, State: stateListen, Inode: 3001, UID: 1000})
	h.sensor.Scan()
	h.sensor.Scan()

	got := h.drain()
	if len(got) != 1 || got[0].Type != "listening_port_opened" || got[0].Data["port"] != 4444 {
		t.Fatalf("got %+v", got)
	}
	if got[0].Kind != KindTelemetry || got[0].File != "" {
		t.Fatal("observation must not carry a file position")
	}

	listeners, attribution := h.sensor.Status.Network()
	if len(listeners) != 2 || attribution != "full" {
		t.Fatalf("heartbeat view %v %s", listeners, attribution)
	}
}

func TestSensorBaselineSurvivesRestart(t *testing.T) {
	h := newHarness(t)
	h.sockets = []Socket{{Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 22, State: stateListen, Inode: 1001}}
	h.sensor.Scan()

	if err := h.sensor.State.Save(); err != nil {
		t.Fatal(err)
	}

	again := LoadState(h.sensor.State.path[:len(h.sensor.State.path)-len("/state.json")])
	fresh, first := again.LearnListeners([]string{"tcp|0.0.0.0|22"})
	if first || len(fresh) != 0 {
		t.Fatalf("restart re-reported a known listener: %v first=%v", fresh, first)
	}
}

func TestSensorOutboundConnectionsAndDedupe(t *testing.T) {
	h := newHarness(t)
	h.sockets = []Socket{
		{Proto: "tcp", LocalIP: "10.0.2.15", LocalPort: 41394, RemoteIP: "45.33.32.156", RemotePort: 4444, State: stateEstablished, Inode: 2001, UID: 1000},
		{Proto: "tcp", LocalIP: "10.0.2.15", LocalPort: 41395, RemoteIP: "185.199.108.153", RemotePort: 4444, State: stateSynSent, Inode: 2002, UID: 1000},
		{Proto: "tcp", LocalIP: "10.0.2.15", LocalPort: 22, RemoteIP: "10.0.2.11", RemotePort: 49152, State: stateEstablished, Inode: 2003},
		{Proto: "tcp", LocalIP: "0.0.0.0", LocalPort: 22, State: stateListen, Inode: 1001},
		{Proto: "tcp", LocalIP: "10.0.2.15", LocalPort: 41396, RemoteIP: "127.0.0.1", RemotePort: 8080, State: stateEstablished, Inode: 2004},
	}

	h.sensor.Scan()
	got := h.drain()

	if len(got) != 2 {
		t.Fatalf("expected the 2 outbound connections only, got %+v", got)
	}

	first := got[0].Data
	if first["process"] != "bash" || first["remote_ip"] != "45.33.32.156" || first["state"] != "established" {
		t.Fatalf("bad data %+v", first)
	}
	if got[1].Data["state"] != "attempt" {
		t.Fatalf("SYN_SENT should be an attempt: %+v", got[1].Data)
	}

	h.sensor.Scan()
	if again := h.drain(); len(again) != 0 {
		t.Fatalf("repeat connection re-reported: %+v", again)
	}

	h.now = h.now.Add(7 * time.Hour)
	h.sensor.Scan()
	if later := h.drain(); len(later) != 2 {
		t.Fatalf("expected re-report after the quiet period, got %d", len(later))
	}
}

func TestSensorGatewayChangeReportedOncePerChange(t *testing.T) {
	h := newHarness(t)
	h.sensor.Scan()
	h.sensor.Scan()

	if got := h.drain(); len(got) != 0 {
		t.Fatalf("stable gateway reported: %+v", got)
	}

	entry := h.arp["192.0.2.1"]
	entry.MAC = "de:ad:be:ef:00:01"
	h.arp["192.0.2.1"] = entry

	h.sensor.Scan()
	h.sensor.Scan()
	got := h.drain()

	if len(got) != 1 || got[0].Type != "arp_gateway_changed" ||
		got[0].Data["old_mac"] != "aa:bb:cc:00:11:22" || got[0].Data["new_mac"] != "de:ad:be:ef:00:01" {
		t.Fatalf("got %+v", got)
	}
}

func TestSensorRateCapAndFullQueueCountDrops(t *testing.T) {
	h := newHarness(t)

	for i := 0; i < 150; i++ {
		h.sockets = append(h.sockets, Socket{
			Proto: "tcp", LocalIP: "10.0.2.15", LocalPort: 40000 + i,
			RemoteIP: "45.33.32." + strconvItoa(i%250+1), RemotePort: 443,
			State: stateEstablished, Inode: uint64(5000 + i),
		})
	}

	h.sensor.Scan()

	if got := h.drain(); len(got) != maxPerMinute {
		t.Fatalf("expected cap of %d, got %d", maxPerMinute, len(got))
	}
	if h.sensor.Status.TelemetryDropped.Load() != 50 {
		t.Fatalf("dropped %d", h.sensor.Status.TelemetryDropped.Load())
	}

	// A full queue must never block the sensor.
	small := make(chan Record, 1)
	h.sensor.Out = small
	h.now = h.now.Add(2 * time.Minute)
	done := make(chan struct{})
	go func() { h.sensor.Scan(); close(done) }()

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("sensor blocked on a full queue")
	}
}

func strconvItoa(i int) string { return strings.TrimSpace(strings.Join([]string{itoa(i)}, "")) }

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	digits := ""
	for i > 0 {
		digits = string(rune('0'+i%10)) + digits
		i /= 10
	}
	return digits
}

func TestShipperSendsObservationsWithoutFilePositions(t *testing.T) {
	var sentType string
	_ = sentType

	status := NewStatus()
	state := LoadState(t.TempDir())
	shipper := &Shipper{State: state, Status: status}

	shipper.confirm([]Record{{Kind: KindTelemetry, Type: "network_connection", ID: "t:1"}})

	if len(state.Files) != 0 || status.LinesSent.Load() != 0 {
		t.Fatalf("observation touched file state: %+v lines=%d", state.Files, status.LinesSent.Load())
	}
}
