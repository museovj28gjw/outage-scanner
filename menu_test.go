package main

import (
	"errors"
	"io/fs"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// Every menu scan gets its own output prefix (no more overwriting).
func TestScanOutName(t *testing.T) {
	ts := time.Date(2026, 12, 3, 23, 20, 5, 0, time.UTC)
	if got := scanOutName("tcp", ts); got != "results-tcp-20261203-232005" {
		t.Fatalf("scanOutName = %q", got)
	}
	if scanOutName("dns", ts) == scanOutName("sni", ts) {
		t.Fatal("different scans must not share an output name")
	}
}

// A missing file gets the data-folder help; any other error is shown
// as is (it used to say "file not found" for a bad CIDR line too).
func TestFileErrText(t *testing.T) {
	missing := fileErrText("data/x.txt", &fs.PathError{Op: "open", Path: "data/x.txt", Err: fs.ErrNotExist})
	if !strings.Contains(missing, "-data") {
		t.Fatalf("missing-file text should explain -data: %q", missing)
	}
	other := fileErrText("data/x.txt", errors.New(`bad CIDR "zzz"`))
	if strings.Contains(other, "پیدا نشد") || !strings.Contains(other, "bad CIDR") {
		t.Fatalf("non-missing error must be shown as is: %q", other)
	}
}

// On the main menu a bare Enter must NOT quit; 0 and EOF do.
func TestMainMenuEnterDoesNotExit(t *testing.T) {
	opts := []string{"a", "b", "c"}
	m := newTestMenu("\n\n2\n")
	if n := m.pick("Main", "Exit", opts, false); n != 2 {
		t.Fatalf("Enter Enter 2 = %d, want 2", n)
	}
	m = newTestMenu("\n0\n")
	if n := m.pick("Main", "Exit", opts, false); n != 0 {
		t.Fatalf("0 must exit, got %d", n)
	}
	m = newTestMenu("\n")
	if n := m.pick("Main", "Exit", opts, false); n != 0 || !m.eof {
		t.Fatalf("EOF must exit, got %d eof=%v", n, m.eof)
	}
}

// The menu's size guard refuses (does not kill the program).
func TestMenuSizeOK(t *testing.T) {
	m := newTestMenu("")
	if !m.sizeOK(1000) || !m.sizeOK(500000) {
		t.Fatal("up to 500000 checks must be allowed")
	}
	if m.sizeOK(500001) {
		t.Fatal("over 500000 checks must be refused")
	}
}

// A late reply to an EARLIER query must be ignored: only the reply with
// the matching transaction ID counts.
func TestDNSClientIgnoresStaleReply(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP:", err)
	}
	defer pc.Close()
	go func() {
		buf := make([]byte, 512)
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		q := append([]byte{}, buf[:n]...)
		// 1) a stale reply with the WRONG ID (looks like an answer)
		stale := append([]byte{}, q...)
		stale[0] ^= 0xff
		stale[2], stale[3] = 0x80, 0x03 // QR=1, rcode=NXDOMAIN
		pc.WriteTo(stale, addr)
		// 2) the real reply: same ID, NOERROR, no answers
		real := append([]byte{}, q...)
		real[2], real[3] = 0x81, 0x80
		pc.WriteTo(real, addr)
	}()
	host, port, _ := net.SplitHostPort(pc.LocalAddr().String())
	conn, err := net.Dial("udp", net.JoinHostPort(host, port))
	if err != nil {
		t.Fatal(err)
	}
	c := &dnsClient{conn: conn, timeout: 2 * time.Second}
	defer c.close()
	rep, err := c.query("example.com", 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if rep.rcode != 0 {
		t.Fatalf("rcode = %d: the stale NXDOMAIN reply was used", rep.rcode)
	}
}

// The installer must start the menu after installing (the bug: it
// printed "Done" and stopped).
func TestInstallScriptStartsMenu(t *testing.T) {
	b, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `outage-scanner" -menu`) {
		t.Fatal("install.sh must exec the scanner with -menu at the end")
	}
	if !strings.Contains(s, "/dev/tty") {
		t.Fatal("install.sh must give the menu /dev/tty when run via curl | bash")
	}
	if !strings.Contains(s, `cd "$ORIG_DIR"`) {
		t.Fatal("install.sh must leave the temp dir before starting the menu")
	}
}

// The full Iran scan is for a server OUTSIDE Iran. From the Iran view
// the menu must refuse BEFORE asking anything (no warning/yes prompt,
// so nothing can start): with no input left, a prompt would hit EOF.
func TestMenuFullScanRefusedInIranView(t *testing.T) {
	m := newTestMenu("")
	m.viewSet, m.inIran = true, true
	m.menuFullScan()
	if m.eof {
		t.Fatal("the full scan asked a question in the Iran view — it must refuse first")
	}
}

// In the abroad view the full scan does go on to ask for confirmation.
func TestMenuFullScanAsksConfirmationAbroad(t *testing.T) {
	m := newTestMenu("")
	m.viewSet, m.inIran = true, false
	m.menuFullScan()
	if !m.eof {
		t.Fatal("abroad view should reach the confirmation question")
	}
}
