package node

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/libp2p/go-libp2p/core/control"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/protocol"
	"github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"

	"p2ptap/pkg/observer"
	"p2ptap/pkg/packet"
	"p2ptap/pkg/tap"
)

// arpIndexEntry is one resolved TAP IP -> (peer, MAC) binding.
type arpIndexEntry struct {
	mac net.HardwareAddr
	pid peer.ID
}

// arpSubnetEntry is one pre-parsed advertised LAN subnet -> (peer, MAC) binding.
// CIDR parsing happens once at index-build time, never on the data path.
type arpSubnetEntry struct {
	net *net.IPNet
	mac net.HardwareAddr
	pid peer.ID
}

// arpIndex is the read-optimized view of peerMeta used for IP→peer resolution.
// Direct TAP IPs are O(1) map lookups; advertised subnets are a short slice
// scan. Both are allocation- and parse-free on the hot path.
type arpIndex struct {
	v4      map[uint32]arpIndexEntry   // direct TAP IPv4 keyed by uint32
	v6      map[[16]byte]arpIndexEntry // direct TAP IPv6 keyed by 16-byte address
	subnets []arpSubnetEntry

	// v4Cover / v6Cover are the union of every advertised subnet, collapsed
	// into disjoint sorted spans. They carry no peer identity: their only job
	// is to answer "can ANY peer's LAN contain this address?" in O(log n),
	// which is the prefilter in front of the longest-prefix scan over subnets.
	// See mayMatchAdvertisedSubnet.
	v4Cover []v4Span
	v6Cover []v6Span
	// coverExact is false when at least one advertised subnet could not be
	// expressed as a span (non-contiguous mask, unsupported family). The
	// prefilter may never claim a miss it cannot prove, so it then defers to
	// the scan for everything, i.e. it degrades to the old behaviour.
	coverExact bool
}

// v4Span is an inclusive IPv4 address range covering one advertised subnet.
type v4Span struct{ lo, hi uint32 }

// v6Span is an inclusive IPv6 address range covering one advertised subnet.
type v6Span struct{ lo, hi [16]byte }

// cmpIP16 orders two 16-byte addresses bytewise (big-endian == numeric order).
func cmpIP16(a, b [16]byte) int {
	for i := 0; i < 16; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

// v4SpanOf converts an IPv4 subnet to its inclusive uint32 range.
func v4SpanOf(netw *net.IPNet) (lo, hi uint32, ok bool) {
	base := netw.IP.To4()
	if base == nil {
		return 0, 0, false
	}
	ones, bits := netw.Mask.Size()
	if bits != 32 || ones < 0 {
		return 0, 0, false
	}
	var mask uint32
	if ones > 0 {
		mask = ^uint32(0) << uint(32-ones)
	}
	lo = binary.BigEndian.Uint32(base) & mask
	return lo, lo | ^mask, true
}

// v6SpanOf converts an IPv6 subnet to its inclusive 16-byte range.
func v6SpanOf(netw *net.IPNet) (lo, hi [16]byte, ok bool) {
	if netw.IP.To4() != nil {
		return lo, hi, false
	}
	base := netw.IP.To16()
	if base == nil {
		return lo, hi, false
	}
	ones, bits := netw.Mask.Size()
	if bits != 128 || ones < 0 {
		return lo, hi, false
	}
	var mask [16]byte
	for i := 0; i < 16; i++ {
		switch {
		case ones >= (i+1)*8:
			mask[i] = 0xff
		case ones <= i*8:
			mask[i] = 0
		default:
			mask[i] = byte(0xff << uint(8-(ones-i*8)))
		}
		lo[i] = base[i] & mask[i]
		hi[i] = lo[i] | ^mask[i]
	}
	return lo, hi, true
}

// buildSubnetCover collapses the advertised subnets into disjoint sorted
// spans. Merging overlaps is what makes the binary search in
// mayMatchAdvertisedSubnet sound: after the merge both lo and hi ascend
// strictly, so "first span whose hi >= x" plus a lo <= x check is exact.
//
// CONTRACT: the advertised subnets are either disjoint or nested, so the union
// is well defined regardless of which peer wins. exact is false when any entry
// could not be converted; the caller must then keep the prefilter disabled.
func buildSubnetCover(subnets []arpSubnetEntry) (v4 []v4Span, v6 []v6Span, exact bool) {
	exact = true
	for _, s := range subnets {
		if s.net == nil {
			exact = false
			continue
		}
		if s.net.IP.To4() != nil {
			lo, hi, ok := v4SpanOf(s.net)
			if !ok {
				exact = false
				continue
			}
			v4 = append(v4, v4Span{lo: lo, hi: hi})
			continue
		}
		lo, hi, ok := v6SpanOf(s.net)
		if !ok {
			exact = false
			continue
		}
		v6 = append(v6, v6Span{lo: lo, hi: hi})
	}

	sort.Slice(v4, func(i, j int) bool { return v4[i].lo < v4[j].lo })
	if len(v4) > 0 {
		out := v4[:1]
		for _, s := range v4[1:] {
			last := &out[len(out)-1]
			if s.lo <= last.hi {
				if s.hi > last.hi {
					last.hi = s.hi
				}
				continue
			}
			out = append(out, s)
		}
		v4 = out
	}

	sort.Slice(v6, func(i, j int) bool { return cmpIP16(v6[i].lo, v6[j].lo) < 0 })
	if len(v6) > 0 {
		out := v6[:1]
		for _, s := range v6[1:] {
			last := &out[len(out)-1]
			if cmpIP16(s.lo, last.hi) <= 0 {
				if cmpIP16(s.hi, last.hi) > 0 {
					last.hi = s.hi
				}
				continue
			}
			out = append(out, s)
		}
		v6 = out
	}
	return v4, v6, exact
}

// mayMatchAdvertisedSubnet reports whether any advertised subnet could
// possibly contain ip. It is a proof of absence, not a lookup: a false result
// is authoritative (skip the scan), a true result still needs the exact
// longest-prefix scan over idx.subnets.
//
// This exists because the scan is the one super-linear step left on the packet
// path: every unroutable WAN destination (i.e. every frame of an Exit Node
// tunnel) pays O(total advertised subnets) to learn nothing. Measured at 256
// peers, that was ~1.16µs per frame, paid twice per frame on Android because
// isMeshLocalIP and ResolvePeerIDByIP each ran their own scan.
func (idx *arpIndex) mayMatchAdvertisedSubnet(ip net.IP) bool {
	if !idx.coverExact {
		return len(idx.subnets) > 0
	}
	if v4 := ip.To4(); v4 != nil {
		n := len(idx.v4Cover)
		if n == 0 {
			return false
		}
		x := binary.BigEndian.Uint32(v4)
		// First span whose hi >= x; every span before it ends below x.
		lo, hi := 0, n
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if idx.v4Cover[mid].hi < x {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		return lo < n && idx.v4Cover[lo].lo <= x
	}
	v6 := ip.To16()
	if v6 == nil || len(idx.v6Cover) == 0 {
		return false
	}
	var x [16]byte
	copy(x[:], v6)
	n := len(idx.v6Cover)
	lo, hi := 0, n
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if cmpIP16(idx.v6Cover[mid].hi, x) < 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo < n && cmpIP16(idx.v6Cover[lo].lo, x) <= 0
}

// parseHWMac is a small helper that returns nil (not an error) for empty/!
// -parseable MAC strings. Used while building the index so a single bad peer
// entry can never break resolution for the others.
func parseHWMac(s string) net.HardwareAddr {
	if s == "" {
		return nil
	}
	if hw, err := net.ParseMAC(s); err == nil {
		return hw
	}
	return nil
}

// parsedAdvertisedSubnets returns the parsed advertised subnets for the current
// config snapshot. Hot path: one atomic load and a pointer comparison, no
// allocation. The slow path parses once and publishes; two goroutines racing on
// a new snapshot both parse but only one Store wins, and both return the same
// nets.
func (n *Node) parsedAdvertisedSubnets() []*net.IPNet {
	slot := n.advertisedNetsSlot()
	cfg := n.config()
	if cfg == nil {
		return nil
	}
	if p := slot.Load(); p != nil && p.cfg == cfg {
		return p.nets
	}

	n.advertisedNetsMu.Lock()
	defer n.advertisedNetsMu.Unlock()
	cfg = n.config()
	if cfg == nil {
		return nil
	}
	if p := slot.Load(); p != nil && p.cfg == cfg {
		return p.nets
	}
	nets := parseAdvertisedSubnets(cfg.AdvertisedSubnets)
	slot.Store(&advertisedNetsCache{cfg: cfg, nets: nets})
	return nets
}

// advertisedNetsSlot returns the cache slot, allocating it on first use.
// NewNode seeds it before the data plane starts; the lazy path only serves test
// Nodes built with a bare &Node{}, which cannot race with a hot reload.
func (n *Node) advertisedNetsSlot() *atomic.Pointer[advertisedNetsCache] {
	if n.advertisedNets == nil {
		n.advertisedNets = new(atomic.Pointer[advertisedNetsCache])
	}
	return n.advertisedNets
}

// isLocalAdvertisedSubnet reports whether target IP falls within any of this
// node's own advertised subnets (i.e. this node is the LAN gateway).
func (n *Node) isLocalAdvertisedSubnet(ip net.IP) bool {
	if ip == nil {
		return false
	}
	for _, cidr := range n.parsedAdvertisedSubnets() {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// storePeerMeta persists peer metadata AND rebuilds the read-optimized ARP index
// so it stays consistent with peerMeta. Must be used at every peerMeta write
// site; do not call n.peerMeta.Store directly for peer records.
func (n *Node) storePeerMeta(pID peer.ID, m PeerMeta) {
	n.peerMeta.Store(pID, m)
	n.rebuildARPIndex()

	// Proactively emit a Gratuitous ARP frame to the local OS TAP adapter so Windows / Linux
	// immediately associates this peer's IP with its MAC without waiting on ARP discovery/timeouts.
	if m.TapIP != "" && m.TapMAC != "" && n.TAP != nil {
		ipStr := strings.Split(m.TapIP, "/")[0]
		if ip := net.ParseIP(ipStr).To4(); ip != nil {
			if mac, err := net.ParseMAC(m.TapMAC); err == nil && len(mac) == 6 {
				// Only overlay-space addresses may be asserted on the local TAP,
				// and never one already claimed by a different peer. storePeerMeta
				// is reached from the meta and LSA streams, which carry no PSK gate
				// (only the data path does), so a mesh peer can claim ANY IP here.
				// Writing a GARP for an off-overlay address puts a gratuitous ARP
				// reply into the host's physical LAN segment — advertising
				// TapIP="192.168.1.1" (the physical gateway) makes the host's OS
				// route LAN traffic to the claiming peer. The caller-side GARP
				// sites at meta.go:105 and meta.go:423 apply both guards; this
				// helper funnels every other caller, so it needs them too.
				if n.isOverlayIP(ip) && !n.isIPClaimedByOtherPeer(ipStr, pID) {
					garpFrame := tap.BuildARPReplyFrame(mac, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, ip, ip)
					_, _ = n.tapWrite(garpFrame)
				}
			}
		}
	}
}

// deletePeerMeta removes a peer record and rebuilds the ARP index.
func (n *Node) deletePeerMeta(pID peer.ID) {
	n.peerMeta.Delete(pID)
	n.rebuildARPIndex()
}

// rebuildARPIndex scans peerMeta once and reconstructs the O(1) resolution
// index. Called only on topology changes (peer add/update/remove), never on the
// per-packet path, so the cost is amortized away from packet processing.
//
// It also performs duplicate-IP detection: when more than one peer claims the
// same direct TAP IPv4, the same direct TAP IPv6, or the same advertised subnet
// CIDR, the conflict is arbitrated by the allowed_subnet_peers ordering (earlier
// in the list = higher priority). Only the winning peer is kept in the index;
// losers are suppressed so resolution stays deterministic, and the conflict is
// recorded for alerting via GetDuplicateIPConflicts.
func (n *Node) rebuildARPIndex() {
	// First pass: collect all claimants per resource key instead of overwriting,
	// so duplicates are observable rather than silently last-writer-wins.
	v4Claims := make(map[uint32][]arpIndexEntry)
	v6Claims := make(map[[16]byte][]arpIndexEntry)
	// allSubnets collects every advertised-subnet entry across all peers so
	// exact-duplicate AND overlapping-prefix detection can run over the whole
	// set (a single peer advertising two prefixes never conflicts with itself).
	var allSubnets []arpSubnetEntry
	n.peerMeta.Range(func(key, value any) bool {
		pID, _ := key.(peer.ID)
		meta := value.(PeerMeta)
		effectiveMAC := parseHWMac(meta.TapMAC)
		if obs := n.observedTapMACFrom(pID); len(obs) == 6 {
			// The MAC actually seen on the wire wins over the advertised one:
			// a peer that rewrote its TAP MAC without re-advertising would
			// otherwise be unreachable. node_streams.go rejects payloads shorter
			// than a full Ethernet header before recording an observed MAC, so a
			// short control probe can never poison this index again.
			effectiveMAC = obs
		}
		if len(effectiveMAC) != 6 {
			if meta.TapIP != "" {
				if ip := net.ParseIP(strings.Split(meta.TapIP, "/")[0]).To4(); ip != nil {
					effectiveMAC = net.HardwareAddr{0x02, 0x00, ip[0], ip[1], ip[2], ip[3]}
				}
			}
			if len(effectiveMAC) != 6 && meta.TapIPv6 != "" {
				if ip6 := net.ParseIP(strings.Split(meta.TapIPv6, "/")[0]).To16(); ip6 != nil {
					effectiveMAC = net.HardwareAddr{0x02, 0x00, ip6[12], ip6[13], ip6[14], ip6[15]}
				}
			}
			if len(effectiveMAC) != 6 {
				effectiveMAC = packet.DefaultTapMAC
			}
		}
		if meta.TapIP != "" {
			if ip := net.ParseIP(strings.Split(meta.TapIP, "/")[0]).To4(); ip != nil {
				k := binary.BigEndian.Uint32(ip)
				v4Claims[k] = append(v4Claims[k], arpIndexEntry{mac: effectiveMAC, pid: pID})
			}
		}
		if meta.TapIPv6 != "" {
			if ip := net.ParseIP(strings.Split(meta.TapIPv6, "/")[0]).To16(); ip != nil {
				var k [16]byte
				copy(k[:], ip)
				v6Claims[k] = append(v6Claims[k], arpIndexEntry{mac: effectiveMAC, pid: pID})
			}
		}
		for _, sub := range meta.AdvertisedSubnets {
			if sub == "" {
				continue
			}
			if validateSubnetCIDR(sub) != nil {
				continue
			}
			if !n.isSubnetPeerAllowed(pID) {
				continue
			}
			if _, ipNet, err := net.ParseCIDR(sub); err == nil {
				allSubnets = append(allSubnets, arpSubnetEntry{net: ipNet, mac: effectiveMAC, pid: pID})
			}
		}
		return true
	})

	order := n.allowedSubnetOrder()

	v4 := make(map[uint32]arpIndexEntry, len(v4Claims))
	v6 := make(map[[16]byte]arpIndexEntry, len(v6Claims))
	var subnets []arpSubnetEntry
	var conflicts []DuplicateIPConflict

	// IPv4 direct TAP addresses.
	for k, claimants := range v4Claims {
		if len(claimants) == 1 {
			v4[k] = claimants[0]
			continue
		}
		pids := entriesToPIDs(claimants)
		winner, losers, reason := arbitratePeers(pids, order)
		v4[k] = entryByPID(claimants, winner)
		conflicts = append(conflicts,
			buildConflict("tap_ip_v4", ipv4Str(k), pids, losers, winner, reason))
	}
	// IPv6 direct TAP addresses.
	for k, claimants := range v6Claims {
		if len(claimants) == 1 {
			v6[k] = claimants[0]
			continue
		}
		pids := entriesToPIDs(claimants)
		winner, losers, reason := arbitratePeers(pids, order)
		v6[k] = entryByPID(claimants, winner)
		conflicts = append(conflicts,
			buildConflict("tap_ip_v6", ipv6Str(k), pids, losers, winner, reason))
	}
	// Advertised subnets: detect exact-duplicate AND overlapping-prefix
	// conflicts, arbitrate, and keep only the winning peer's subnet in the
	// routing index (losers are dropped so L2/L3 resolution stays deterministic).
	subnets, subnetConflicts := n.resolveSubnetConflicts(allSubnets, order)
	conflicts = append(conflicts, subnetConflicts...)

	n.arpIndexMu.Lock()
	v4Cover, v6Cover, coverExact := buildSubnetCover(subnets)
	n.arpIndex = &arpIndex{
		v4: v4, v6: v6, subnets: subnets,
		v4Cover: v4Cover, v6Cover: v6Cover, coverExact: coverExact,
	}
	n.arpIndexMu.Unlock()

	// Record + alert (deduplicated) conflicts outside the index lock.
	n.setDuplicateIPConflicts(conflicts)
}

// resolveSubnetConflicts detects duplicate and overlapping advertised subnets
// across all peers and arbitrates each conflict. Two CIDR blocks either are
// disjoint or one contains the other, so "overlap" is detected as one block
// containing the other (equal blocks are exact duplicates).
//
// Only a byte-identical CIDR is ambiguous enough to warrant suppression: two
// peers announcing the same /24 cannot be told apart by any prefix match, so the
// lower-priority announcement is dropped. Strict containment (one prefix inside
// another) is NOT ambiguous — the more specific prefix names exactly the
// addresses it owns — so both entries are kept and longest-prefix wins at lookup
// time (surviving is sorted below). Dropping the contained prefix used to
// blackhole it outright: 10.0.1.0/24 behind peer B became unreachable the moment
// peer A announced 10.0.0.0/16. Contained conflicts are still reported, with an
// empty Losers list, so the overlap stays visible without telling
// isSubnetRouteSuppressed to withdraw an OS route that is actually correct.
//
// A single peer advertising two overlapping prefixes of its own never conflicts
// (a.pid == b.pid is skipped) — overlapping private LANs behind one node are
// legitimate and must all route.
func (n *Node) resolveSubnetConflicts(allSubnets []arpSubnetEntry, order []string) ([]arpSubnetEntry, []DuplicateIPConflict) {
	dropped := make([]bool, len(allSubnets))
	var conflicts []DuplicateIPConflict

	for i := 0; i < len(allSubnets); i++ {
		if dropped[i] {
			continue
		}
		for j := i + 1; j < len(allSubnets); j++ {
			if dropped[j] {
				continue
			}
			a, b := allSubnets[i], allSubnets[j]
			if a.pid == b.pid {
				continue // same peer: its own overlapping prefixes never conflict
			}
			if !netsOverlap(a.net, b.net) {
				continue
			}
			winner, _, arbReason := arbitratePeers([]peer.ID{a.pid, b.pid}, order)
			var loser arpSubnetEntry
			var loserIdx int
			if winner == a.pid {
				loser, loserIdx = b, j
			} else {
				loser, loserIdx = a, i
			}
			if cidrEqual(a.net, b.net) {
				dropped[loserIdx] = true
				conflicts = append(conflicts, buildConflict(
					"advertised_subnet", a.net.String(),
					[]peer.ID{a.pid, b.pid},
					[]peer.ID{loser.pid},
					winner, arbReason+" | subnet "+a.net.String()+
						" is announced by both peers; lower-priority announcement suppressed from routing index",
				))
				continue
			}
			winnerEntry := b
			if winner == a.pid {
				winnerEntry = a
			}
			conflicts = append(conflicts, buildConflict(
				"advertised_subnet_overlap", loser.net.String(),
				[]peer.ID{a.pid, b.pid},
				nil,
				winner, arbReason+" | subnet "+loser.net.String()+
					" is contained in higher-priority subnet "+winnerEntry.net.String()+
					"; both kept and longest-prefix match resolves the overlap",
			))
		}
	}

	surviving := make([]arpSubnetEntry, 0, len(allSubnets))
	for i, e := range allSubnets {
		if !dropped[i] {
			surviving = append(surviving, e)
		}
	}
	// Longest prefix first. Every lookup over idx.subnets returns the FIRST
	// matching entry, so this ordering is what turns the scan into a
	// longest-prefix match. Stable, so peers at equal prefix length keep their
	// arbitration order.
	sort.SliceStable(surviving, func(x, y int) bool {
		ax, _ := surviving[x].net.Mask.Size()
		ay, _ := surviving[y].net.Mask.Size()
		return ax > ay
	})
	return surviving, conflicts
}

// isSubnetRouteSuppressed reports whether the given advertised subnet from the
// given peer must NOT be installed as an OS route, because a duplicate or
// overlapping subnet was arbitrated in favour of a higher-priority peer. The ARP
// index already suppresses the loser's L2/L3 resolution (resolveSubnetConflicts);
// this keeps the OS routing table consistent so we never install a conflicting
// or blackhole route for the suppressed subnet.
//
// The recorded conflict's Resource is always the LOSER's CIDR (the exact
// duplicate or the smaller overlapping block), so a direct CIDR match against
// cidr is the correct test, and the advertising peer must appear among Losers.
func (n *Node) isSubnetRouteSuppressed(remotePeer peer.ID, cidr string) bool {
	for _, c := range n.GetDuplicateIPConflicts() {
		if c.ResourceType != "advertised_subnet" && c.ResourceType != "advertised_subnet_overlap" {
			continue
		}
		if c.Resource != cidr {
			continue
		}
		for _, l := range c.Losers {
			if l == remotePeer.String() {
				return true
			}
		}
	}
	return false
}

// entriesToPIDs extracts the peer IDs from a slice of arpIndexEntry.
func entriesToPIDs(entries []arpIndexEntry) []peer.ID {
	pids := make([]peer.ID, len(entries))
	for i, e := range entries {
		pids[i] = e.pid
	}
	return pids
}

// entryByPID returns the arpIndexEntry whose pid matches, or the zero value.
func entryByPID(entries []arpIndexEntry, pid peer.ID) arpIndexEntry {
	for _, e := range entries {
		if e.pid == pid {
			return e
		}
	}
	return arpIndexEntry{}
}

// ipv4Str renders a uint32 key back to its dotted-quad form for conflict output.
func ipv4Str(b uint32) string {
	return net.IPv4(byte(b>>24), byte(b>>16), byte(b>>8), byte(b)).String()
}

// ipv6Str renders a 16-byte key back to its canonical string form.
func ipv6Str(b [16]byte) string {
	return net.IP(b[:]).String()
}

func loadOrGenerateNodeKey(keyPath string) (crypto.PrivKey, error) {
	if priv, err := tryLoadNodeKey(keyPath); err != nil || priv != nil {
		return priv, err
	}
	return generateNodeKeyFile(keyPath)
}

// tryLoadNodeKey reads the identity key at keyPath. It opens the path and then
// stats and reads the opened fd rather than the path, which is what makes this
// safe against a symlink that has been swapped in to point at a different file:
// the inode stat'ed here is the inode that is read, so the permission test
// below applies to the bytes actually loaded. The old code did EvalSymlinks,
// compared the resolved string to the requested one, and refused on any
// difference — which broke Android, whose app data directory is reached through
// the system symlink /data/user/0/<pkg> -> /data/data/<pkg>. The key read
// refused and the node minted a fresh ephemeral identity on every start, so a
// device reported a different Peer ID each time it connected and every address
// its mesh peers had saved for it went dead.
//
// nil, nil is the "no file yet, generate one" answer; it is distinct from
// an error, so a key file that exists but cannot be read is never papered
// over with a new identity.
func tryLoadNodeKey(keyPath string) (crypto.PrivKey, error) {
	f, err := os.Open(keyPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	mode := info.Mode().Perm()
	if !nodeKeyModeAccepted(runtime.GOOS, mode) {
		// A symlink that resolves to a world-readable decoy shows up here as
		// mode 0644 and is refused, which is the attack this check exists for.
		return nil, fmt.Errorf("node key file %s has insecure permissions %o (must be 0600 or stricter)", keyPath, mode)
	}
	if warnKeyMode(runtime.GOOS, mode) {
		log.Warn("node key file %s reports permissions %o; mode bits are not enforced on this platform, so the key is used as-is", keyPath, mode)
	}
	keyBytes, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	return crypto.UnmarshalPrivateKey(keyBytes)
}

// nodeKeyModeAccepted reports whether a key file carrying the given permission
// bits may be loaded on the given OS. Unix tracks permissions in the inode, so
// there a world-readable key is refused outright. Windows stores access control
// in ACLs and os.Stat reports 0666 for every regular file, so refusing there
// would discard a perfectly good key on every start — the Peer ID changing
// under the user on each connection, with the addresses other peers had saved
// for this node all pointing at a dead identity. Android is the same story from
// the other direction: the key sits in the app's private internal storage, which
// no other uid can read whatever the mode bits say, so refusing would burn a
// mesh membership over a bit pattern.
func nodeKeyModeAccepted(osName string, mode os.FileMode) bool {
	switch osName {
	case "windows", "android":
		return true
	}
	return mode&0077 == 0
}

// warnKeyMode reports whether a permissive mode is worth logging on the given
// OS. Android is the only platform where the bits are meaningful enough to note
// but not trustworthy enough to refuse, and the usual cause of a deviation is a
// key pushed from a desktop over adb with that machine's umask applied. On
// Windows every regular file reports 0666, so logging it would fire on every
// start for no information.
func warnKeyMode(osName string, mode os.FileMode) bool {
	return osName == "android" && mode&0077 != 0
}

// generateNodeKeyFile mints a new identity and persists it to keyPath before
// returning it. The key is only handed back once it is on disk: a caller that
// receives a key which was not persisted would keep a Peer ID it can never
// reproduce, which is the one outcome worse than failing to start.
func generateNodeKeyFile(keyPath string) (crypto.PrivKey, error) {
	// Generate new Ed25519 keypair
	priv, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		return nil, err
	}

	keyBytes, err := crypto.MarshalPrivateKey(priv)
	if err != nil {
		return nil, err
	}

	dir := filepath.Dir(keyPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("create node key directory for %s: %w", keyPath, err)
	}

	// Atomic write: WriteFile truncates on failure, potentially destroying an
	// existing key. Use CreateTemp → Write → Close → Rename.
	//
	// Every failure below returns an error and a nil key instead of handing back
	// the freshly generated secret. Returning priv with a nil error made a
	// persistence failure indistinguishable from success to the caller, which
	// then used the key, reported a normal start, and had lost it by the next
	// launch — a new Peer ID on every start. The caller could not even tell:
	// tryLoadNodeKey answered "no file yet" the next time around, so the node
	// silently rejoined the mesh as a stranger while every peer's saved address
	// for it went dead. A node that cannot remember its identity must not start.
	tmp, err := os.CreateTemp(dir, ".nodekey-*")
	if err != nil {
		return nil, fmt.Errorf("create node key file for %s: %w", keyPath, err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(keyBytes); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return nil, fmt.Errorf("write node key file %s: %w", keyPath, err)
	}
	if err := tmp.Sync(); err != nil {
		// Durability, not identity: the bytes are already in this file and the
		// rename below still publishes them. Losing them needs an OS-level crash
		// between here and the rename, so this is worth a warning and no more.
		log.Warn("Failed to sync key file %s: %v", keyPath, err)
	}
	tmp.Close()
	os.Chmod(tmpName, 0600)
	// Windows does not enforce POSIX mode bits (os.Stat reports 0666 for every
	// regular file), so the chmod above is a no-op there. Tighten the ACL
	// instead so only the current user (plus SYSTEM/Administrators) can read
	// the key — otherwise every local user could steal the mesh identity.
	if runtime.GOOS == "windows" {
		tightenWindowsKeyACL(tmpName)
	}
	if err := os.Rename(tmpName, keyPath); err != nil {
		os.Remove(tmpName)
		return nil, fmt.Errorf("publish node key file %s: %w", keyPath, err)
	}
	log.Info("Generated new persistent identity key: %s", keyPath)
	return priv, nil
}

// tightenWindowsKeyACL restricts a key file so only the current user, SYSTEM
// and Administrators can access it. Windows ignores POSIX mode bits, so
// os.Chmod(0600) leaves the file readable by every local user through the
// inherited directory ACL; icacls replaces the inherited entries with an
// explicit allow list. Failures are logged, not fatal: a key left on the
// inherited ACL is still better than refusing to start.
func tightenWindowsKeyACL(path string) {
	user := os.Getenv("USERNAME")
	if user == "" {
		user = os.Getenv("USER")
	}
	if user == "" {
		log.Warn("cannot tighten ACL on %s: no current user name available", path)
		return
	}
	args := []string{
		path,
		"/inheritance:r",
		"/grant:r", user + ":F",
		"/grant:r", "SYSTEM:F",
		"/grant:r", "Administrators:F",
	}
	if out, err := exec.Command("icacls", args...).CombinedOutput(); err != nil {
		log.Warn("icacls failed to tighten ACL on %s: %v (%s)", path, err, strings.TrimSpace(string(out)))
	}
}

func computeKeyFingerprint(keyPath string) string {
	if data, err := os.ReadFile(keyPath); err == nil {
		h := sha256.Sum256(data)
		return hex.EncodeToString(h[:8])
	}
	return "dynamic-key"
}

// IsVirtualIP returns true if webUIIP is in the same subnet as tapIP, but NOT equal to tapIP itself (Category 2).
func IsVirtualIP(webUIIPStr, tapIPStr string) bool {
	if webUIIPStr == "" || webUIIPStr == "0.0.0.0" || webUIIPStr == "127.0.0.1" || webUIIPStr == "auto" {
		return false // Category 1: Non-virtual
	}

	cleanWebUI := strings.Split(webUIIPStr, "/")[0]
	webIP := net.ParseIP(cleanWebUI)
	if webIP == nil {
		return false
	}

	cleanTap, tapSubnet, err := net.ParseCIDR(tapIPStr)
	if err != nil {
		cleanTap = net.ParseIP(strings.Split(tapIPStr, "/")[0])
	}

	// Category 3: Same IP as tap_ip (Non-virtual)
	if cleanTap != nil && webIP.Equal(cleanTap) {
		return false
	}

	// Category 2: Different IP within TAP subnet OR dedicated Virtual IP
	if tapSubnet != nil && tapSubnet.Contains(webIP) {
		return true
	}

	return true
}

func isTapMultiaddr(a multiaddr.Multiaddr, tapIPv4, tapIPv6, webUIPv4, webUIPv6 string) bool {
	if ip4Str, err := a.ValueForProtocol(multiaddr.P_IP4); err == nil && ip4Str != "" {
		ip4 := net.ParseIP(ip4Str)
		if ip4 != nil {
			if tapIPv4 != "" {
				_, tapCIDR4, err := net.ParseCIDR(tapIPv4)
				if err == nil && tapCIDR4.Contains(ip4) {
					return true
				}
			}
			if webUIPv4 != "" && webUIPv4 != "0.0.0.0" && webUIPv4 != "127.0.0.1" && webUIPv4 != "auto" {
				cleanWebUIPv4, _, _ := strings.Cut(webUIPv4, "/")
				if ip4Str == cleanWebUIPv4 {
					return true
				}
			}
		}
	}
	if ip6Str, err := a.ValueForProtocol(multiaddr.P_IP6); err == nil && ip6Str != "" {
		ip6 := net.ParseIP(ip6Str)
		if ip6 != nil {
			if tapIPv6 != "" {
				_, tapCIDR6, err := net.ParseCIDR(tapIPv6)
				if err == nil && tapCIDR6.Contains(ip6) {
					return true
				}
			}
			if webUIPv6 != "" && webUIPv6 != "::" && webUIPv6 != "auto" {
				cleanWebUIPv6, _, _ := strings.Cut(webUIPv6, "/")
				if ip6Str == cleanWebUIPv6 {
					return true
				}
			}
		}
	}
	return false
}

// filterAdvertisedAddrs returns the subset of addrs that are safe to advertise
// to remote peers during libp2p identify. It drops two classes that must never
// be broadcast:
//
//   - TAP virtual-device addresses (circular P2P dialing risk), and
//   - loopback addresses (127.0.0.0/8 and ::1): these are only reachable from
//     this same host, so a peer that learns them would attempt — and always
//     fail — to dial us on 127.0.0.1 / ::1, which is impossible across
//     machines. Advertising them also pollutes the peer's address book with
//     dead entries.
//
// This is the single source of truth used by libp2p.AddrsFactory (the only
// place that decides which listen addrs get broadcast) and by the local
// circuit-relay registration. Keep it the one filter for outbound addresses.
func filterAdvertisedAddrs(addrs []multiaddr.Multiaddr, tapIP, tapIPv6, webUIListenIP, webUIListenIPv6 string) []multiaddr.Multiaddr {
	filtered := make([]multiaddr.Multiaddr, 0, len(addrs))
	for _, a := range addrs {
		if isTapMultiaddr(a, tapIP, tapIPv6, webUIListenIP, webUIListenIPv6) {
			continue
		}
		if manet.IsIPLoopback(a) {
			continue
		}
		filtered = append(filtered, a)
	}
	return filtered
}

// reflexiveUDPAddrs pairs the public IP observed by STUN with the real bound
// port of each of our own UDP listeners.
//
// STUN's reply is the mapped address of the throwaway socket the binder used
// to probe, whose port no listener is bound to. Advertising it as-is puts an
// address into identify that can never be dialed — and it is the only public
// address a NATed node has, so every cross-NAT peer dials it, times out, and
// settles for relay. The guaranteed failure also feeds the swarm's black hole
// counter, and the holepuncher advertises the same dead port as its punch
// target, so DCUtR can never succeed either.
//
// Only the IP is worth keeping. The port has to come from one of our own
// listeners: that pairing is valid on a port-preserving NAT, which is exactly
// the property STUN just proved (mapped port == local source port), and a
// no-op anywhere else.
func reflexiveUDPAddrs(stunAddrs, listeners []multiaddr.Multiaddr) []multiaddr.Multiaddr {
	const udpTag = "/udp/"
	type shape struct {
		port  string
		proto string
	}
	seen := map[string]bool{}
	var shapes []shape
	for _, a := range listeners {
		s := a.String()
		i := strings.Index(s, udpTag)
		if i < 0 {
			continue
		}
		rest := s[i+len(udpTag):]
		slash := strings.IndexByte(rest, '/')
		if slash < 0 {
			continue
		}
		port, proto := rest[:slash], rest[slash:]
		if port == "" || port == "0" {
			continue
		}
		if seen[port+proto] {
			continue
		}
		seen[port+proto] = true
		shapes = append(shapes, shape{port: port, proto: proto})
	}
	if len(shapes) == 0 {
		return nil
	}
	out := make([]multiaddr.Multiaddr, 0, len(stunAddrs)*len(shapes))
	for _, sa := range stunAddrs {
		s := sa.String()
		i := strings.Index(s, udpTag)
		if i < 0 {
			continue
		}
		ipPrefix := s[:i] // "/ip4/<publicIP>" or "/ip6/<publicIP>"
		for _, sh := range shapes {
			ma, err := multiaddr.NewMultiaddr(ipPrefix + udpTag + sh.port + sh.proto)
			if err != nil {
				continue
			}
			out = append(out, ma)
		}
	}
	return out
}

// overlayCIDRs holds the TAP/mesh CIDR ranges derived from the node's config.
// Only addresses inside these ranges are treated as overlay (TAP-routed); other
// private/LAN addresses are NOT filtered, preserving direct LAN connectivity.
var overlayCIDRs atomic.Pointer[[]*net.IPNet]

func setOverlayCIDRs(tapIPv4, tapIPv6 string) {
	cidrs := make([]*net.IPNet, 0, 2)
	if tapIPv4 != "" {
		if _, cidr, err := net.ParseCIDR(tapIPv4); err == nil {
			cidrs = append(cidrs, cidr)
		}
	}
	if tapIPv6 != "" {
		if _, cidr, err := net.ParseCIDR(tapIPv6); err == nil {
			cidrs = append(cidrs, cidr)
		}
	}
	// Always publish the new snapshot, including an empty one. Leaving the
	// previous value in place when a node has no configured TAP prefix causes
	// a later Node instance to inherit another instance's overlay exclusions.
	overlayCIDRs.Store(&cidrs)
}

// isOverlayMultiaddr reports whether the multiaddr's IP falls inside the node's
// configured TAP/mesh overlay CIDRs. These addresses are routed through the
// virtual TAP tunnel; dialing them directly creates a recursion loop.
// Only the node's own TAP CIDRs are matched — other private/LAN addresses
// (e.g. a peer's 10.0.1.50/24 LAN when our TAP is 10.0.0.0/24) are NOT filtered.
func isOverlayMultiaddr(a multiaddr.Multiaddr) bool {
	ip, err := manet.ToIP(a)
	if err != nil {
		return false
	}
	ptr := overlayCIDRs.Load()
	if ptr == nil {
		return false
	}
	for _, cidr := range *ptr {
		if cidr.Contains(ip) {
			return true
		}
	}
	return false
}

// filterUndialableAddrs drops multiaddrs that point to non-routable,
// locally-reserved, or SSRF-dangerous address ranges. It is the receive-side
// counterpart to filterAdvertisedAddrs: even if a peer advertises an address
// we must never dial, we refuse to connect to it.
//
// Filtered: loopback, overlay/TAP, link-local, unspecified, multicast,
// and broadcast. These ranges are never legitimate P2P dial targets and would
// either fail immediately or leak to internal services (SSRF).
func filterUndialableAddrs(addrs []multiaddr.Multiaddr) []multiaddr.Multiaddr {
	if len(addrs) == 0 {
		return addrs
	}
	filtered := make([]multiaddr.Multiaddr, 0, len(addrs))
	for _, a := range addrs {
		if manet.IsIPLoopback(a) {
			continue
		}
		if isOverlayMultiaddr(a) {
			continue
		}
		if isSSRFBlockedAddr(a) {
			continue
		}
		filtered = append(filtered, a)
	}
	return filtered
}

// isSSRFBlockedAddr reports whether a multiaddr points to a link-local,
// unspecified, multicast, or broadcast address. These ranges are never
// legitimate for a P2P dial target. IPv4-mapped IPv6 addresses (e.g.
// ::ffff:169.254.x.x) are handled transparently by net.IP's methods.
func isSSRFBlockedAddr(a multiaddr.Multiaddr) bool {
	ip, err := manet.ToIP(a)
	if err != nil || ip == nil {
		return false
	}
	return ip.IsLinkLocalUnicast() ||
		ip.IsUnspecified() ||
		ip.IsMulticast() ||
		ip.Equal(net.IPv4bcast)
}

// overlayConnGater is a libp2p.ConnectionGater that rejects any dial to an
// overlay (TAP/mesh) address — 10.0.0.0/8, 172.16.0.0/12, fd00::/8.  Without
// this, libp2p's internal dial paths (DHT, AutoRelay, DCUtR, hole punching)
// would happily connect to a peer's TAP address, routing traffic back
// through our own tunnel and creating a recursion loop.
type overlayConnGater struct{}

func (g *overlayConnGater) InterceptPeerDial(peer.ID) bool { return true }
func (g *overlayConnGater) InterceptAddrDial(pid peer.ID, a multiaddr.Multiaddr) bool {
	return !isOverlayMultiaddr(a)
}
func (g *overlayConnGater) InterceptAccept(cm network.ConnMultiaddrs) bool { return true }
func (g *overlayConnGater) InterceptSecured(network.Direction, peer.ID, network.ConnMultiaddrs) bool {
	return true
}
func (g *overlayConnGater) InterceptUpgraded(network.Conn) (bool, control.DisconnectReason) {
	return true, 0
}

func (n *Node) isLocalWebUIVirtualPacket(payload []byte) bool {
	if len(payload) < 14 {
		return false
	}

	// Check if source or destination MAC is the interceptor's virtual MAC
	if bytes.Equal(payload[0:6], observer.InterceptorMAC) || bytes.Equal(payload[6:12], observer.InterceptorMAC) {
		return true
	}

	ethType := binary.BigEndian.Uint16(payload[12:14])

	// Check for IPv4 packets involving the virtual WebUI IP
	if n.virtualWebUIV4IPUint32 > 0 && ethType == packet.EtherTypeIPv4 && len(payload) >= 34 {
		dstIPUint32 := binary.BigEndian.Uint32(payload[30:34])
		if dstIPUint32 == n.virtualWebUIV4IPUint32 {
			return true
		}
		srcIPUint32 := binary.BigEndian.Uint32(payload[26:30])
		if srcIPUint32 == n.virtualWebUIV4IPUint32 {
			return true
		}
	}

	// Check for ARP packets involving the virtual WebUI IP
	if n.virtualWebUIV4IPUint32 > 0 && ethType == packet.EtherTypeARP && len(payload) >= 42 {
		targetIPUint32 := binary.BigEndian.Uint32(payload[38:42])
		if targetIPUint32 == n.virtualWebUIV4IPUint32 {
			return true
		}
		senderIPUint32 := binary.BigEndian.Uint32(payload[28:32])
		if senderIPUint32 == n.virtualWebUIV4IPUint32 {
			return true
		}
	}

	// Check for IPv6 packets involving the virtual WebUI IP
	if n.virtualWebUIV6IP != nil && ethType == packet.EtherTypeIPv6 && len(payload) >= 54 {
		if bytes.Equal(payload[38:54], n.virtualWebUIV6IP) { // dstIP
			return true
		}
		if bytes.Equal(payload[22:38], n.virtualWebUIV6IP) { // srcIP
			return true
		}
	}

	return false
}

// isExitNodeActive reports whether this node currently has an Exit Node default
// route installed (i.e. system traffic is being hijacked to a remote peer).
// It reads the atomic mirror on the GatewayManager so the data-plane hot path
// does not have to take gm.mu.
func (n *Node) isExitNodeActive() bool {
	if n.Gateway == nil {
		return false
	}
	return n.Gateway.IsExitNodeActive()
}

// getExitPeerMAC returns the TAP MAC of the currently active Exit Node peer, or
// nil when no Exit Node is active / its MAC is unknown.  The Exit Node peer is the
// L2 next hop that transit traffic must be delivered to.
func (n *Node) getExitPeerMAC() net.HardwareAddr {
	if n.Gateway == nil {
		return nil
	}
	pID := n.Gateway.ActiveExitPeerPID()
	if pID == "" {
		if exitPeerID := n.Gateway.ActiveExitPeerID(); exitPeerID != "" {
			pID, _ = peer.Decode(exitPeerID)
		}
	}
	if pID == "" {
		return nil
	}
	return n.lookupPeerTapMAC(pID)
}

// lookupPeerTapMAC returns the effective TAP MAC of the given peer, prioritizing
// the observed wire MAC if available, falling back to metadata TapMAC.
func (n *Node) lookupPeerTapMAC(pID peer.ID) net.HardwareAddr {
	if obs := n.observedTapMACFrom(pID); len(obs) == 6 {
		return obs
	}
	val, ok := n.peerMeta.Load(pID)
	if !ok {
		return nil
	}
	meta := val.(PeerMeta)
	if meta.TapMAC == "" {
		return nil
	}
	hw, err := net.ParseMAC(meta.TapMAC)
	if err != nil {
		return nil
	}
	return hw
}

// frameDstIP parses the destination IPv4/IPv6/ARP-target address out of an
// Ethernet frame WITHOUT copying it. The returned slice ALIASES frame, so it is
// only valid for as long as frame is (on the TAP path: until the read buffer is
// refilled). Returns nil for non-IP frames or runt frames.
//
// This is the hot-path variant. Every consumer in processTapFrame - peer
// resolution, isMeshLocalAddress and the unicast-flood suppression - only reads
// the address and never retains it, so aliasing is safe there. The old code
// called extractFrameDstIP instead, which allocates a fresh 4- or 16-byte slice;
// with the exit-node path reaching three of those call sites per frame, that was
// up to three heap allocations per forwarded packet purely to read 4 bytes.
func frameDstIP(frame []byte) net.IP {
	if len(frame) < 34 {
		return nil
	}
	switch binary.BigEndian.Uint16(frame[12:14]) {
	case packet.EtherTypeIPv4:
		return net.IP(frame[30:34])
	case packet.EtherTypeIPv6:
		if len(frame) < 54 {
			return nil
		}
		return net.IP(frame[38:54])
	case packet.EtherTypeARP:
		if len(frame) < 42 {
			return nil
		}
		return net.IP(frame[38:42])
	}
	return nil
}

// extractFrameDstIP is the owning variant of frameDstIP: it returns a copy that
// stays valid after frame is reused. Keep using this for any caller that stores
// or returns the address; the TAP hot path must use frameDstIP instead.
func extractFrameDstIP(frame []byte) net.IP {
	ip := frameDstIP(frame)
	if ip == nil {
		return nil
	}
	return net.IP(append([]byte(nil), ip...))
}

// lookupPeerMACByIPv4 resolves a peer by its own direct TAP IPv4 address (O(1)
// index lookup). Advertised-subnet targets are handled by the separate
// lookupPeerMACByAdvertisedSubnet stage, mirroring resolveProxyMAC's two-stage
// decision so the proxy "via" classification stays correct.
func (n *Node) lookupPeerMACByIPv4(ip net.IP) (net.HardwareAddr, peer.ID) {
	target := ip.To4()
	if target == nil {
		return nil, ""
	}
	n.arpIndexMu.RLock()
	idx := n.arpIndex
	n.arpIndexMu.RUnlock()
	if idx == nil {
		return nil, ""
	}
	if e, ok := idx.v4[binary.BigEndian.Uint32(target)]; ok {
		return e.mac, e.pid
	}
	return nil, ""
}

// resolvePeerIDByIP is the unified multi-stage fallback resolver for an IP:
// direct TAP IPv4/IPv6, then advertised LAN subnet. O(1) + O(subnets) over the
// read-optimized index, with no per-call CIDR/MAC parsing.
func (n *Node) ResolvePeerIDByIP(ip net.IP) (peer.ID, net.HardwareAddr) {
	if ip == nil {
		return "", nil
	}
	n.arpIndexMu.RLock()
	idx := n.arpIndex
	n.arpIndexMu.RUnlock()
	if idx == nil {
		return "", nil
	}
	// 1. Direct match by TAP IP (IPv4 takes the uint32 fast path; IPv6 falls
	// back to the string-keyed map).
	if v4 := ip.To4(); v4 != nil {
		if e, ok := idx.v4[binary.BigEndian.Uint32(v4)]; ok {
			return e.pid, e.mac
		}
	} else if v6 := ip.To16(); v6 != nil {
		var k [16]byte
		copy(k[:], v6)
		if e, ok := idx.v6[k]; ok {
			return e.pid, e.mac
		}
	}
	// 2. Advertised LAN subnet match. The coverage prefilter proves the common
	// case (a WAN destination owned by nobody) in O(log n) instead of scanning
	// every advertised subnet.
	if !idx.mayMatchAdvertisedSubnet(ip) {
		return "", nil
	}
	for _, s := range idx.subnets {
		if s.net.Contains(ip) {
			return s.pid, s.mac
		}
	}
	return "", nil
}

// lookupPeerIDByAdvertisedSubnet resolves a peer by an advertised LAN subnet
// (O(subnets) index scan over pre-parsed CIDRs).  Used to learn the peer's MAC
// into the local MAC table after an ARP/NDP proxy reply so subsequent unicast
// frames route directly instead of being flooded.
// lookupPeerMACByAdvertisedSubnet is the MAC-returning counterpart of the same
// lookup.
func (n *Node) lookupPeerIDByAdvertisedSubnet(ip net.IP) peer.ID {
	if ip == nil {
		return ""
	}
	n.arpIndexMu.RLock()
	idx := n.arpIndex
	n.arpIndexMu.RUnlock()
	if idx == nil {
		return ""
	}
	if !idx.mayMatchAdvertisedSubnet(ip) {
		return ""
	}
	for _, s := range idx.subnets {
		if s.net.Contains(ip) {
			return s.pid
		}
	}
	return ""
}

func (n *Node) lookupPeerMACByAdvertisedSubnet(ip net.IP) net.HardwareAddr {
	if ip == nil {
		return nil
	}
	n.arpIndexMu.RLock()
	idx := n.arpIndex
	n.arpIndexMu.RUnlock()
	if idx == nil {
		return nil
	}
	if !idx.mayMatchAdvertisedSubnet(ip) {
		return nil
	}
	for _, s := range idx.subnets {
		if s.net.Contains(ip) {
			return s.mac
		}
	}
	return nil
}

// frameDstIPs extracts the IPv4 and/or IPv6 destination address from an
// Ethernet frame payload (min 14-byte header). Either return value may be nil
// when the frame is not IPv4/IPv6 or too short. Used to apply the unified
// routing decision table (advertised subnet -> mesh, everything else -> exit)
// in both the direct-Rx and relay-Rx paths so they stay consistent.
func frameDstIPs(payload []byte) (v4 net.IP, v6 net.IP) {
	if len(payload) < 14 {
		return nil, nil
	}
	switch binary.BigEndian.Uint16(payload[12:14]) {
	case packet.EtherTypeIPv4: // IPv4
		if len(payload) >= 34 {
			v4 = net.IP(append([]byte(nil), payload[30:34]...))
		}
	case packet.EtherTypeIPv6: // IPv6
		if len(payload) >= 54 {
			v6 = net.IP(append([]byte(nil), payload[38:54]...))
		}
	}
	return v4, v6
}

// lookupPeerMACByIPv6 resolves a peer by its own direct TAP IPv6 address (O(1)
// index lookup). The key is the raw 16-byte address so the hot path performs
// zero allocations (mirroring the uint32 IPv4 map).
func (n *Node) lookupPeerMACByIPv6(ip net.IP) (net.HardwareAddr, peer.ID) {
	target := ip.To16()
	if target == nil {
		return nil, ""
	}
	var k [16]byte
	copy(k[:], target)
	n.arpIndexMu.RLock()
	idx := n.arpIndex
	n.arpIndexMu.RUnlock()
	if idx == nil {
		return nil, ""
	}
	if e, ok := idx.v6[k]; ok {
		return e.mac, e.pid
	}
	return nil, ""
}

// learnPeerAddressFromFrame automatically learns a peer's IPv4/IPv6 from an inbound
// Ethernet frame into peer metadata and injects a gratuitous ARP or Neighbor Advertisement
// into the local TAP device, ensuring the local OS kernel ARP/NDP tables are hot and immediate
// unicast return replies can be emitted without broadcast ARP/NDP resolution delay.
func (n *Node) learnPeerAddressFromFrame(srcPeer peer.ID, srcMAC net.HardwareAddr, payload []byte) {
	if len(payload) < 14 || len(srcMAC) != 6 || srcPeer == "" || (n.Host != nil && srcPeer == n.Host.ID()) {
		return
	}
	ethType := binary.BigEndian.Uint16(payload[12:14])
	// IPv4 (0x0800)
	if ethType == packet.EtherTypeIPv4 && len(payload) >= 34 {
		srcIP := net.IP(payload[26:30]).To4()
		if srcIP != nil && !srcIP.IsUnspecified() && !srcIP.IsMulticast() && !srcIP.IsLoopback() {
			// CRITICAL GUARD: Only learn IP addresses that belong to the local overlay mesh network!
			// External WAN/Internet addresses (e.g. 8.8.8.8) returning from an Exit Node MUST NEVER
			// be learned as the Exit Node's TapIP. Doing so poisons peerMeta, overwrites the peer's
			// real IP in arpIndex, breaks subsequent ARP proxy resolution on both ends, and corrupts routing.
			if n.localV4Net != nil && !n.localV4Net.Contains(srcIP) {
				return
			}
			if n.localV4Net == nil && !srcIP.IsPrivate() && !srcIP.IsLinkLocalUnicast() {
				return
			}
			val, ok := n.peerMeta.Load(srcPeer)
			var m PeerMeta
			if ok {
				m = val.(PeerMeta)
			}
			changed := false
			// PERF: hoisted once AND routed through the ip_tracker hash-indexed
			// caches — the original code re-rendered these 2-4 times per frame;
			// plain net.IP.String()/HardwareAddr.String() here was still two
			// fresh renders per mesh-local frame even on the no-op path.
			srcIPStr := ipv4ToString(srcIP)
			srcMACStr := macToString(srcMAC)
			if m.TapIP == "" {
				// Anti-spoof: before writing a fresh TapIP on the first frame,
				// verify the claimed srcIP is not already owned by another peer.
				// Without this, an attacker sends srcIP=victim's TapIP and the
				// function sets the attacker's peerMeta with the victim's IP,
				// then emits GARP mapping victim's IP → attacker's MAC — a
				// one-frame L2 MITM.
				if !n.isIPClaimedByOtherPeer(srcIPStr, srcPeer) {
					m.TapIP = srcIPStr + "/24"
					changed = true
				}
			}
			// Anti-spoof: only accept the frame's srcIP as the sender's TapIP if
			// it matches the sender's already-advertised TapIP. Without this, an
			// attacker sends srcIP=victim's TapIP and the function overwrites the
			// attacker's peerMeta with the victim's IP, then emits GARP/NA mapping
			// victim's IP → attacker's MAC — a one-frame L2 MITM.
			cleanTapIP, _, _ := strings.Cut(m.TapIP, "/")
			if m.TapIP != "" && cleanTapIP != srcIPStr {
				// srcIP does not match the sender's advertised TapIP — don't learn
				// or emit GARP/NA. But do learn the MAC if it differs.
				if m.TapMAC == "" || m.TapMAC != srcMACStr {
					m.TapMAC = srcMACStr
					n.storePeerMeta(srcPeer, m)
				}
				return
			}
			if (m.TapMAC == "" || m.TapMAC != srcMACStr) && cleanTapIP == srcIPStr {
				m.TapMAC = srcMACStr
				changed = true
			}
			if changed {
				n.storePeerMeta(srcPeer, m)
				if n.TAP != nil && (n.localV4Net == nil || n.localV4Net.Contains(srcIP)) {
					garpFrame := tap.BuildARPReplyFrame(srcMAC, net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, srcIP, srcIP)
					_, _ = n.tapWrite(garpFrame)
				}
			}
		}
		return
	}
	// IPv6 (0x86DD)
	if ethType == packet.EtherTypeIPv6 && len(payload) >= 54 {
		srcIP := net.IP(payload[22:38])
		if srcIP != nil && !srcIP.IsUnspecified() && !srcIP.IsMulticast() && !srcIP.IsLoopback() {
			// Only learn IPv6 addresses belonging to the mesh subnet or ULA (fc00::/7) / link-local
			if n.localV6Net != nil && !n.localV6Net.Contains(srcIP) {
				return
			}
			if n.localV6Net == nil && srcIP.IsGlobalUnicast() && (len(srcIP) > 0 && (srcIP[0]&0xfe) != 0xfc) {
				return
			}
			val, ok := n.peerMeta.Load(srcPeer)
			var m PeerMeta
			if ok {
				m = val.(PeerMeta)
			}
			changed := false
			// PERF: hoisted once, same as the IPv4 twin above (hash-indexed
			// caches, zero-alloc steady state).
			srcIPStr := ipv6ToString(srcIP)
			srcMACStr := macToString(srcMAC)
			if m.TapIPv6 == "" {
				// Anti-spoof: before writing a fresh TapIPv6 on the first frame,
				// verify the claimed srcIP is not already owned by another peer.
				if !n.isIPClaimedByOtherPeer(srcIPStr, srcPeer) {
					m.TapIPv6 = srcIPStr + "/64"
					changed = true
				}
			}
			cleanTapIPv6, _, _ := strings.Cut(m.TapIPv6, "/")
			if m.TapIPv6 != "" && cleanTapIPv6 != srcIPStr {
				// Anti-spoof: srcIP doesn't match the sender's advertised TapIPv6.
				if m.TapMAC == "" || m.TapMAC != srcMACStr {
					m.TapMAC = srcMACStr
					n.storePeerMeta(srcPeer, m)
				}
				return
			}
			if (m.TapMAC == "" || m.TapMAC != srcMACStr) && cleanTapIPv6 == srcIPStr {
				m.TapMAC = srcMACStr
				changed = true
			}
			if changed {
				n.storePeerMeta(srcPeer, m)
				if n.TAP != nil && (n.localV6Net == nil || n.localV6Net.Contains(srcIP)) {
					naFrame := tap.BuildIPv6NeighborAdvertisementFrameWithMAC(srcMAC, net.HardwareAddr{0x33, 0x33, 0x00, 0x00, 0x00, 0x01}, srcIP, net.ParseIP("ff02::1"))
					if len(naFrame) > 0 {
						_, _ = n.tapWrite(naFrame)
					}
				}
			}
		}
	}
}

// proxyResolution is the result of resolveProxyMAC: which MAC to answer an ARP/NDP
// request with, and how it was resolved. The four cases (direct peer, advertised
// subnet peer, Exit Node catch-all, local TAP) are identical for IPv4 ARP and IPv6
// NDP — only the lookup functions and the "is this my local IP" test differ by L3
// family. resolveProxyMAC encodes that single decision table so the IPv4 and IPv6
// proxy branches in processTapFrame stay in lockstep.
type proxyResolution struct {
	mac    net.HardwareAddr
	peerID peer.ID // valid only when Via == proxyViaPeer
	via    proxyVia
}

type proxyVia int

const (
	proxyViaNone   proxyVia = iota // not for us → let frame propagate
	proxyViaPeer                   // a known peer's IP (TapIP/TapIPv6)
	proxyViaSubnet                 // a peer's advertised subnet
	proxyViaExit                   // active Exit Node catch-all (or local MAC fallback)
	proxyViaLocal                  // our own TAP IP / WebUI virtual IP
)

func (v proxyVia) String() string {
	switch v {
	case proxyViaPeer:
		return "peer"
	case proxyViaSubnet:
		return "subnet"
	case proxyViaExit:
		return "exit"
	case proxyViaLocal:
		return "local"
	default:
		return "none"
	}
}

// resolveProxyMAC runs the unified four-stage ARP/NDP proxy decision for a single
// target IP. direct resolves a peer by its own TAP IP, subnet resolves a peer by an
// advertised subnet, isLocal reports whether target is one of our own addresses, and
// isExit/exitMAC expose the Exit Node catch-all. The Exit fallback to localMAC mirrors
// the gateway behaviour: the OS only needs *a* MAC to emit the transit frame, which is
// later rewritten to the Exit server's real TAP MAC on arrival.
func (n *Node) resolveProxyMAC(
	target net.IP,
	direct func(net.IP) (net.HardwareAddr, peer.ID),
	subnet func(net.IP) net.HardwareAddr,
	isLocal func(net.IP) bool,
) proxyResolution {
	if mac, pid := direct(target); mac != nil {
		return proxyResolution{mac: mac, peerID: pid, via: proxyViaPeer}
	}
	if mac := subnet(target); mac != nil {
		return proxyResolution{mac: mac, via: proxyViaSubnet}
	}
	if n.isExitNodeActive() {
		exitMAC := n.getExitPeerMAC()
		if len(exitMAC) != 6 {
			exitMAC = n.localMAC
		}
		if len(exitMAC) == 6 {
			return proxyResolution{mac: exitMAC, via: proxyViaExit}
		}
	}
	if isLocal(target) {
		localMAC := n.localMAC
		if len(localMAC) != 6 {
			localMAC = packet.DefaultTapMAC
		}
		return proxyResolution{mac: localMAC, via: proxyViaLocal}
	}
	return proxyResolution{via: proxyViaNone}
}

// extractCleanTransportMA extracts pure IP+Port transport components from exotic multiaddrs
func extractCleanTransportMA(ma multiaddr.Multiaddr) (multiaddr.Multiaddr, error) {
	var components []multiaddr.Component
	multiaddr.ForEach(ma, func(c multiaddr.Component) bool {
		code := c.Protocol().Code
		if code == multiaddr.P_IP4 || code == multiaddr.P_IP6 || code == multiaddr.P_TCP || code == multiaddr.P_UDP {
			components = append(components, c)
			if code == multiaddr.P_TCP || code == multiaddr.P_UDP {
				return false // stop after base transport port
			}
		}
		return true
	})
	if len(components) < 2 {
		return nil, fmt.Errorf("insufficient transport components in %s", ma.String())
	}
	var res multiaddr.Multiaddr
	for _, c := range components {
		if res == nil {
			res = c.Multiaddr()
		} else {
			res = res.Encapsulate(c.Multiaddr())
		}
	}
	return res, nil
}

// Protocol identifiers for the various stream handlers.
const (
	LSAProtocolID          protocol.ID = "/p2ptap/linkstate/1.0.0"
	OverlayRelayProtocolID protocol.ID = "/p2ptap/relay/1.0.0"

	// RelayCtrlProtocolID is the CONTROL-PLANE relay protocol. It tunnels an
	// arbitrary per-peer control stream (SeqSync / LSA / Meta) from an origin
	// peer to a final target peer THROUGH one or more intermediate relay peers,
	// so that two peers which are never directly connected can still negotiate
	// an end-to-end cipher and exchange identity. Unlike OverlayRelayProtocolID
	// (which only forwards TAP data frames hop-by-hop), RelayCtrl carries the
	// inner control handshake bytes verbatim; the intermediate hop(s) never
	// interpret them. The final hop rewrites the stream's logical peer to the
	// true origin so the cipher / identity is keyed on the real counterpart,
	// not on the relay.
	RelayCtrlProtocolID protocol.ID = "/p2ptap/relay-ctrl/1.0.0"

	// BootRelayProtocolID is the DATA-PLANE relay-over-backbone protocol. A
	// node opens one long-lived /p2ptap/boot-relay/1.0.0 stream to each
	// connected boot AFTER PSK auth; every frame it cannot deliver directly or
	// via an overlay-relay peer is wrapped in a routing.PackBootRelayFrame
	// envelope (inner TAP payload stays end-to-end encrypted for the final
	// destination) and written to this uplink. The boot bridges the frame to
	// the destination's own boot-relay uplink — across the boot backbone if the
	// two nodes are attached to different boots — which is exactly what closes
	// the cross-boot data gap that Circuit Relay v2 (per-boot) cannot span.
	// The boot never holds a per-peer cipher with the node (it advertises
	// ObfEnabled=false), so no hop-by-hop obfuscate wrapping is applied; the
	// in-band netID tag (carried by PackBootRelayFrame) is what enforces PSK
	// isolation at the destination boot.
	BootRelayProtocolID protocol.ID = "/p2ptap/boot-relay/1.0.0"

	// WebRTCSignalProtocolID is the WebRTC SIGNALING protocol. Two peers that
	// already have any connection (direct / overlay-relay / boot circuit) use it
	// to exchange the SDP offer/answer for a full-ICE WebRTC data-channel link,
	// which can then traverse NAT the webrtc-direct transport cannot (it infers
	// a single host candidate from a multiaddr and is only reachable when the
	// LISTENER has a public address). The negotiated connection is registered as
	// a stream on the peer and carries TAP frames like any other path.
	WebRTCSignalProtocolID protocol.ID = "/p2ptap/webrtc-signal/1.0.0"
)
