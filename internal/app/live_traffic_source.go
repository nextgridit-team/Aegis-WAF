package app

import (
	"encoding/json"
	"net/netip"
)

const (
	liveSourceLAN      = "lan"
	liveSourceInternet = "internet"
)

// liveClientNetworks adds source_network to each live-traffic event and
// returns the local address that every event in the sample shares, when there
// is one. Clients classified as Local network by their address object or by a
// private, loopback or link-local resolved address are LAN; everything else is
// Internet. A single repeated local address usually means a container network
// or proxy hides the real clients, so callers may hint at trusted proxies.
func liveClientNetworks(raw []byte) ([]byte, string, error) {
	var events []map[string]json.RawMessage
	if e := json.Unmarshal(raw, &events); e != nil {
		return nil, "", e
	}
	peers := make([]string, 0, len(events))
	for _, event := range events {
		peer, locationSource, e := liveEventPeer(event)
		if e != nil {
			return nil, "", e
		}
		network := liveSourceNetwork(peer, locationSource)
		if event["source_network"], e = json.Marshal(network); e != nil {
			return nil, "", e
		}
		peers = append(peers, peer)
	}
	encoded, e := json.Marshal(events)
	if e != nil {
		return nil, "", e
	}
	return encoded, sharedLocalPeer(peers), nil
}

// liveSourceNetwork classifies a resolved client address as LAN or Internet.
func liveSourceNetwork(peer, locationSource string) string {
	if locationSource == "local_reference" || locationSource == "local_unlocated" || liveLocalAddress(peer) {
		return liveSourceLAN
	}
	return liveSourceInternet
}

// liveLocalAddress reports a private, loopback or link-local address. An empty
// or malformed value is never local.
func liveLocalAddress(value string) bool {
	ip, e := netip.ParseAddr(value)
	if e != nil {
		return false
	}
	return isLocalIP(ip.WithZone("").Unmap())
}

// localPeerNetworks is the one definition of a local client address: RFC 1918
// and IPv6 unique local, loopback, link-local unicast, and the IPv4-mapped
// IPv6 forms of those ranges. Go classification and the SQL totals predicate
// both read this list.
var localPeerNetworks = []string{
	"10.0.0.0/8",
	"172.16.0.0/12",
	"192.168.0.0/16",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"fc00::/7",
	"::1/128",
	"fe80::/10",
	"::ffff:10.0.0.0/104",
	"::ffff:172.16.0.0/108",
	"::ffff:192.168.0.0/112",
	"::ffff:127.0.0.0/104",
	"::ffff:169.254.0.0/112",
}

var localPeerPrefixes = func() []netip.Prefix {
	prefixes := make([]netip.Prefix, 0, len(localPeerNetworks))
	for _, network := range localPeerNetworks {
		prefixes = append(prefixes, netip.MustParsePrefix(network))
	}
	return prefixes
}()

func isLocalIP(ip netip.Addr) bool {
	for _, prefix := range localPeerPrefixes {
		if prefix.Contains(ip) {
			return true
		}
	}
	return false
}

// sharedLocalPeer returns the one local address every peer shares, or empty
// when the sample is empty, mixed, public or unparseable.
func sharedLocalPeer(peers []string) string {
	if len(peers) == 0 {
		return ""
	}
	first, e := netip.ParseAddr(peers[0])
	if e != nil {
		return ""
	}
	first = first.WithZone("").Unmap()
	if !isLocalIP(first) {
		return ""
	}
	for _, peer := range peers[1:] {
		other, e := netip.ParseAddr(peer)
		if e != nil || other.WithZone("").Unmap() != first {
			return ""
		}
	}
	return first.String()
}

func liveEventPeer(event map[string]json.RawMessage) (string, string, error) {
	var peer, locationSource string
	if raw, ok := event["peer"]; ok {
		if e := json.Unmarshal(raw, &peer); e != nil {
			return "", "", e
		}
	}
	if raw, ok := event["location_source"]; ok {
		if e := json.Unmarshal(raw, &locationSource); e != nil {
			return "", "", e
		}
	}
	return peer, locationSource, nil
}
