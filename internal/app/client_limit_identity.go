package app

import "net/netip"

// clientLimitPrefixBits is the prefix length per-client state counts an
// IPv6 client on: an ordinary connection can use any address in its /64,
// so finer state would count one sender as many clients.
const clientLimitPrefixBits = 64

// clientLimitAddr is the address per-client state is keyed on. An IPv4
// address (including one written in IPv6 form, which is unmapped first)
// stays itself; an IPv6 address counts per its /64. Logging, address
// lists, countries and operator-scoped blocks keep the exact address.
func clientLimitAddr(ip netip.Addr) netip.Addr {
	ip = ip.Unmap()
	if !ip.Is6() {
		return ip
	}
	return netip.PrefixFrom(ip, clientLimitPrefixBits).Masked().Addr()
}

// clientLimitKey is the string form of clientLimitAddr.
func clientLimitKey(ip netip.Addr) string {
	return clientLimitAddr(ip).String()
}

// clientLimitText adapts a textual client address to the per-client limit
// identity: a parseable IPv6 address counts per its /64, and anything that
// does not parse is kept as written.
func clientLimitText(raw string) string {
	ip, e := netip.ParseAddr(raw)
	if e != nil || ip.Zone() != "" {
		return raw
	}
	return clientLimitKey(ip)
}
