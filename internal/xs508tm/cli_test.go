package xs508tm

import (
	"testing"
	"time"
)

// Real replies from an XS508TM, firmware 7.8.11.21 (2026-12-25).
const (
	runCfgXg2 = "show running-config interface 0/2\r\n\r\n!Current Configuration:\r\n!\r\ninterface  xg2\r\nmtu 9198\r\nvlan participation include 100\r\nvlan tagging 100\r\nexit\r\n\r\n(XS508TM)#"
	runCfgXg5 = "show running-config interface 0/5\r\n\r\n!Current Configuration:\r\n!\r\ninterface  xg5\r\nexit\r\n\r\n(XS508TM)#"
	vlan77    = "show vlan 77\r\n\r\nVLAN does not exist.\r\n\r\n(XS508TM)#"
)

func TestParsePortMTU(t *testing.T) {
	if got, err := parsePortMTU(2, runCfgXg2); err != nil || got != 9198 {
		t.Fatalf("xg2: got %d, %v; want 9198", got, err)
	}
	// No mtu line in a real block = shipped default.
	if got, err := parsePortMTU(5, runCfgXg5); err != nil || got != DefaultPortMTU {
		t.Fatalf("xg5: got %d, %v; want %d", got, err, DefaultPortMTU)
	}
	// An empty or truncated reply is NOT the default - that was the phantom
	// 1500 -> 9198 diff under parallel plans.
	for name, out := range map[string]string{
		"empty":      "",
		"echo only":  "show running-config interface 0/2\r\n",
		"other port": runCfgXg5,
	} {
		if _, err := parsePortMTU(2, out); err == nil {
			t.Errorf("%s: want an error, got none", name)
		}
	}
}

func TestShowVLANMissingVsEmpty(t *testing.T) {
	if _, ok := parseShowVLAN(77, vlan77); ok {
		t.Fatal("vlan 77 should parse as absent")
	}
	if !vlanMissing.MatchString(vlan77) {
		t.Fatal("the switch's own 'does not exist' must be recognised")
	}
	if vlanMissing.MatchString("") {
		t.Fatal("an empty reply must not look like 'does not exist'")
	}
}

// A CLI session holds the same mutex as REST calls, so nothing else reaches
// the switch until it is closed.
func TestCLISessionBlocksREST(t *testing.T) {
	m := newMockSwitch(t)
	c, err := NewClient(m.srv.URL, "admin", "password", true)
	if err != nil {
		t.Fatal(err)
	}
	c.mu.Lock() // what DialCLI does on success
	cli := &CLI{owner: c}

	done := make(chan error, 1)
	go func() { _, err := c.GetSystemInformation(); done <- err }()
	select {
	case <-done:
		t.Fatal("a REST call ran while a CLI session was open")
	case <-time.After(300 * time.Millisecond):
	}
	cli.Close()
	cli.Close() // idempotent: must not double-unlock
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("REST after Close: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("REST call still blocked after Close")
	}
}

// A failed dial must give the lock back.
func TestDialCLIFailureReleasesLock(t *testing.T) {
	c, err := NewClient("https://127.0.0.1:1", "admin", "password", true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.DialCLI(); err == nil {
		t.Fatal("expected a dial error")
	}
	if !c.mu.TryLock() {
		t.Fatal("DialCLI kept the mutex after failing")
	}
	c.mu.Unlock()
}
