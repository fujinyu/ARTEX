// Derived from Lscan's pkg/portdb/portdb.go (MIT License, Copyright (c) 2026 Lscan contributors).

package portdb

// PortDefaultProtocol returns the default service label for a port number,
// preferring the short commonlist label and falling back to the detailed
// IANA list; "unknown" when neither table knows the port.
func PortDefaultProtocol(port int) (result string) {
	result = "unknown"
	if name, ok := commonlist[port]; ok {
		return name
	} else if name, ok := detailedlist[port]; ok {
		return name
	}
	return result
}
