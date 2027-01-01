// Derived from Lscan's pkg/portdb/portdb_test.go (MIT License, Copyright (c) 2026 Lscan contributors).

package portdb

import (
	"strings"
	"testing"
)

// Common-port labels must stay stable: the same value feeds scanner output,
// asset inventories and exports, so renaming one splits the same host across
// two service names.
func TestPortDefaultProtocolKnown(t *testing.T) {
	cases := map[int]string{
		21:    "ftp",
		22:    "ssh",
		23:    "telnet",
		25:    "smtp",
		53:    "dns",
		80:    "http",
		139:   "netbios",
		443:   "https",
		445:   "Microsoft-DS",
		1433:  "Microsoft-SQL-Server",
		1521:  "Oracle8i Listener / nCube License Manager",
		1723:  "pptp",
		3306:  "mysql",
		3389:  "RDP",
		5432:  "psql",
		5900:  "vnc server",
		6379:  "redis",
		6443:  "kubernetes",
		8080:  "http-proxy",
		8443:  "https-alt",
		9200:  "elasticsearch",
		11211: "Memcached",
		27017: "MongoDB",
	}
	for port, want := range cases {
		if got := PortDefaultProtocol(port); got != want {
			t.Errorf("PortDefaultProtocol(%d) = %q, want %q", port, got, want)
		}
	}
}

// Unlisted ports must fall back to "unknown"; callers use that value to
// decide whether a port was identified at all.
func TestPortDefaultProtocolUnknown(t *testing.T) {
	for _, port := range []int{0, -1, 65001, 65535, 65536, 999999} {
		if got := PortDefaultProtocol(port); got != "unknown" {
			t.Errorf("PortDefaultProtocol(%d) = %q, want unknown", port, got)
		}
	}
}

// commonlist must win over detailedlist so common ports get the short label
// ("mysql") instead of the long IANA description.
func TestCommonListTakesPrecedence(t *testing.T) {
	if got := PortDefaultProtocol(3306); got != "mysql" {
		t.Fatalf("3306 = %q, want short label mysql", got)
	}
	_, inCommon := commonlist[3306]
	_, inDetail := detailedlist[3306]
	if !inCommon || !inDetail {
		t.Fatal("3306 must exist in both tables to test precedence")
	}
	if commonlist[3306] == detailedlist[3306] {
		t.Fatal("both tables label 3306 identically; precedence is untestable")
	}
}

// Data hygiene: keys must be valid ports; values must be non-empty, without
// surrounding whitespace, and not pure digits.
func TestPortTablesAreSane(t *testing.T) {
	check := func(name string, m map[int]string) {
		for port, label := range m {
			if port < 1 || port > 65535 {
				t.Errorf("%s: invalid port key %d", name, port)
			}
			if strings.TrimSpace(label) == "" {
				t.Errorf("%s: empty label for port %d", name, port)
			}
			if label != strings.TrimSpace(label) {
				t.Errorf("%s: port %d label has surrounding whitespace %q", name, port, label)
			}
			if strings.Trim(label, "0123456789") == "" {
				t.Errorf("%s: port %d label is pure digits %q", name, port, label)
			}
		}
	}
	check("commonlist", commonlist)
	check("detailedlist", detailedlist)
	if len(commonlist) < 50 {
		t.Errorf("commonlist has only %d entries, looks truncated", len(commonlist))
	}
	if len(detailedlist) < 3000 {
		t.Errorf("detailedlist has only %d entries, looks truncated", len(detailedlist))
	}
}
