package node

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/libp2p/go-libp2p"
	dht "github.com/libp2p/go-libp2p-kad-dht"
	libp2pconnmgr "github.com/libp2p/go-libp2p/core/connmgr"
	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/event"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/network"
	"github.com/libp2p/go-libp2p/core/peer"
	"github.com/libp2p/go-libp2p/core/peerstore"
	"github.com/libp2p/go-libp2p/core/pnet"
	tpt "github.com/libp2p/go-libp2p/core/transport"
	"github.com/libp2p/go-libp2p/p2p/discovery/mdns"
	autorelay "github.com/libp2p/go-libp2p/p2p/host/autorelay"
	yamux "github.com/libp2p/go-libp2p/p2p/muxer/yamux"
	"github.com/libp2p/go-libp2p/p2p/net/swarm"
	"github.com/libp2p/go-libp2p/p2p/protocol/holepunch"
	p2ptls "github.com/libp2p/go-libp2p/p2p/security/tls"
	quict "github.com/libp2p/go-libp2p/p2p/transport/quic"
	quicreuse "github.com/libp2p/go-libp2p/p2p/transport/quicreuse"
	tcpt "github.com/libp2p/go-libp2p/p2p/transport/tcp"
	webrtc "github.com/libp2p/go-libp2p/p2p/transport/webrtc"
	webtransport "github.com/libp2p/go-libp2p/p2p/transport/webtransport"
	"github.com/multiformats/go-multiaddr"
	manet "github.com/multiformats/go-multiaddr/net"

	"p2ptap/pkg/config"
	"p2ptap/pkg/logger"
	"p2ptap/pkg/maddrutil"
	"p2ptap/pkg/meta"
	"p2ptap/pkg/obfuscate"
	"p2ptap/pkg/observer"
	"p2ptap/pkg/routing"
	vswitch "p2ptap/pkg/switch"
	"p2ptap/pkg/tap"
)

var log = logger.New("Node")

type PeerMeta struct {
	NodeName          string    `json:"node_name"`
	TapIP             string    `json:"tap_ip"`
	TapIPv6           string    `json:"tap_ipv6"`
	TapMAC            string    `json:"tap_mac"`
	OSArch            string    `json:"os_arch"`
	Version           string    `json:"version"`
	UptimeSec         int64     `json:"uptime_sec"`
	Reachability      string    `json:"reachability"`
	IsExitNode        bool      `json:"is_exit_node"`
	ExitNAT           bool      `json:"exit_nat"`
	TxSpeed           uint64    `json:"tx_speed"`
	RxSpeed           uint64    `json:"rx_speed"`
	TotalTx           uint64    `json:"total_tx"`
	TotalRx           uint64    `json:"total_rx"`
	AdvertisedSubnets []string  `json:"advertised_subnets"`
	SyncSource        string    `json:"sync_source"`
	LastSync          time.Time `json:"last_sync"`
}

type Node struct {
	Host      host.Host
	DHT       *dht.IpfsDHT
	Config    *config.Config
	stunState *nodeSTUNState
	// turnState is allocated before libp2p.New so the QUIC socket hook and
	// AddrsFactory capture the same per-Node TURN resources.
	turnState      *nodeTURNState
	turnBinderDone chan struct{}
	// configPtr is the atomically-swappable configuration snapshot that the
	// data plane reads through n.config(). Hot-reload publishes a fresh
	// *config.Config here; the exported Config field stays on the immutable
	// construction-time baseline, so init/control-time code and tests that read
	// Config directly never race with a reload. Per-frame paths MUST go through
	// config() to observe reloads race-free.
	//
	// It is a *pointer* to the atomic so code that is built before the Node
	// exists (the libp2p transport factories, which run inside libp2p.New) can
	// capture the same slot and read a hot-reloaded config later. NewNode always
	// allocates it; the nil fallbacks in config()/SetConfig exist only for test
	// Nodes built with a bare &Node{}.
	configPtr *atomic.Pointer[config.Config]
	// advertisedNets is the parsed cache of config.AdvertisedSubnets for the
	// current snapshot (see advertisedNetsCache / advertisedNets in
	// node_util.go). Same pointer-to-atomic shape as configPtr so test Nodes
	// built with a bare &Node{} still get a lazy fallback; advertisedNetsMu
	// serialises the slow parse-and-publish path only.
	advertisedNets   *atomic.Pointer[advertisedNetsCache]
	advertisedNetsMu sync.Mutex
	// aclRules is the compiled ACL ruleset for the current snapshot (see
	// compiledACL / compileACL in acl.go). Same pointer-to-atomic shape, so a
	// bare &Node{} test Node gets a lazy fallback; aclRulesMu serialises the
	// compile-and-publish slow path only.
	aclRules     *atomic.Pointer[compiledACL]
	aclRulesMu   sync.Mutex
	aclRulesOnce sync.Once
	TAP          tap.TAPDevice
	MACTable     *vswitch.ShardedMACTable
	Packer       *obfuscate.FramePacker
	// coalescer merges short unicast TAP frames per destination so the padding
	// rule has nothing to pad (see coalesce_tx.go). Nil when the node runs
	// without a packer; started in Start(), drained on shutdown.
	coalescer *txCoalescer
	// Per-peer anti-replay windows. Every inbound frame (direct, relay, boot-
	// relay) does a Load on the hot path; the old RWMutex-guarded map made that
	// a process-wide lock on ALL peers' receive paths. Deduplicator is itself
	// mutex-protected, so a lock-free sync.Map lookup is safe and drops the
	// hot-path lock entirely. Values are *obfuscate.Deduplicator.
	dedupPeers sync.Map

	// Per-peer inbound stream gates for the data-plane / probe handlers a peer
	// can drive at high rate (see stream_gate.go). Bounding these is what keeps
	// a stream flood from pinning a 65 KiB buffer + goroutine per stream without
	// bound; the NullResourceManager must stay for the TAP path, so the cap has
	// to live here, per peer.
	streamGateData          *streamGate
	streamGateRelay         *streamGate
	streamGateEcho          *streamGate
	streamGateLSA           *streamGate
	streamGateMeta          *streamGate
	streamGateRelayCtrl     *streamGate
	streamGateTapProbeAck   *streamGate
	streamGateWebRTCSignal  *streamGate
	// peerLocalEpochs holds the PER-PEER anti-replay epoch this node stamps into
	// the SeqID of every frame it sends to each remote peer. Unlike the old
	// single node-wide conn epoch, rotating the epoch for ONE reconnecting peer
	// (refreshEpochOnReconnect) only mutates that peer's entry here — the dedup
	// windows of every OTHER peer are untouched, so a reconnect of peer A never
	// disrupts B or C. The epoch is independent of the negotiated cipher and is
	// re-anchored on the peer during every SeqSync handshake / lightweight
	// epochSync.
	peerLocalEpochs sync.Map // peer.ID -> uint64 (12-bit epoch)
	// peerTxSeq holds the PER-PEER outbound frame/fragment sequence ledgers
	// (peer.ID -> *peerTxLedger). The structured SeqID counter used to be a
	// single process-wide value, which made every peer observe a sparse
	// subsequence — and the multipath receive-side reorder buffer cannot tell a
	// sparse sequence from packet loss, so it delayed every frame by the
	// force-release timeout. See tx_seq.go.
	peerTxSeq  sync.Map       // peer.ID -> *peerTxLedger
	bcastDedup bcastDedupRing // content-based dedup for bcast/mcast frames from multiple peers
	Dispatcher *StrategyDispatcher
	// Collector is the WebUI telemetry sink. It is an interface (observer.Collector)
	// so the domain core never imports the concrete web package.
	Collector observer.Collector
	// WebSrv is the running WebUI server, exposed only through its Shutdown method.
	WebSrv observer.WebServer
	// Interceptor is the userspace TAP interceptor (WebUI virtual-IP handling),
	// injected by the cmd layer so node stays free of the web package.
	Interceptor observer.FrameFilter
	// WebUI wiring hooks injected by cmd to keep node from importing web directly.
	MakeCollector          func() observer.Collector
	MakeInterceptor        func(virtualIP, virtualIPv6 string, port int, collector observer.Collector, cfg *config.Config, cfgPath string) observer.FrameFilter
	StartWebServer         func(collector observer.Collector, bindIP, bindIPv6 string, port int, cfg *config.Config, cfgPath string, socketProtectHook func(network, address string, c syscall.RawConn) error) (observer.WebServer, error)
	IPTracker              *IPTrafficTracker
	Router                 *routing.Router
	Gateway                *GatewayManager
	NFTManager             *NFTManager
	virtualWebUIV4IP       net.IP
	virtualWebUIV4IPUint32 uint32
	virtualWebUIV6IP       net.IP
	localV4IP              net.IP
	localV4Net             *net.IPNet
	localV6IP              net.IP
	localV6Net             *net.IPNet
	localMAC               net.HardwareAddr
	peerMeta               sync.Map
	// arpIndex is a read-optimized, parse-free view of peerMeta for O(1) IP→peer
	// resolution used by the ARP/NDP proxy and the unicast-fallback path. It is
	// rebuilt on every peerMeta mutation (store/delete) so it stays consistent;
	// lookups never parse CIDRs or MACs, eliminating the per-packet allocation
	// and parsing that the previous peerMeta.Range() scans performed.
	arpIndexMu sync.RWMutex
	arpIndex   *arpIndex
	// dupIPConflicts holds the currently detected duplicate-IP / duplicate-subnet
	// conflicts and their arbitration verdicts (see dup_ip_arbitration.go). It is
	// rebuilt alongside arpIndex on every topology change and surfaced via
	// GetDuplicateIPConflicts for alerting/observability.
	dupIPConflictsMu     sync.Mutex
	dupIPConflicts       []DuplicateIPConflict
	cachedRoutesMu       sync.RWMutex
	cachedRoutes         map[peer.ID]routing.RouteInfo
	cachedRoutesAt       time.Time
	cachedRoutesRevision uint64
	cachedRouteSnapshot  atomic.Pointer[nodeRouteSnapshot]
	relayLatencyMu       sync.RWMutex
	relayLatency         map[peer.ID]time.Duration // per-relay-peer RTT cache
	relayAuthMu          sync.Mutex
	// relayAuthInProgress dedups concurrent relay-auth attempts per peer.
	relayAuthInProgress map[peer.ID]bool
	// relayAuthLastAttempt backs the relay-auth retry cooldown (see
	// tryClaimRelayAuth in node_connect.go). Guarded by relayAuthMu.
	relayAuthLastAttempt map[peer.ID]time.Time
	// relayAuthTickets caches the session ticket each boot minted for this node
	// (peer.ID -> *relayTicketCache). A cached, unexpired ticket lets a reconnect
	// authenticate with a single short round-trip instead of a full
	// challenge-response. Entries are replaced on every successful auth.
	relayAuthTickets sync.Map

	// relayOnlyPeers tracks peers whose ONLY working path is a circuit relay
	// (e.g. mDNS-discovered peers on a private subnet we cannot reach directly).
	// Such peers must be dialed relay-first (Fix 1) and kept alive (Fix 2) so
	// their end-to-end circuit is not silently cut on idle.
	relayOnlyMu    sync.RWMutex
	relayOnlyPeers map[peer.ID]bool
	// relayUpgradeFails counts consecutive failed direct-upgrade attempts per
	// peer and relayUpgradeNext records the earliest time the upgrade loop may
	// retry that peer. Both are guarded by relayOnlyMu. They keep a peer that
	// can never be reached directly from burning a dial (and an 8s DHT lookup)
	// on every tick forever.
	relayUpgradeFails map[peer.ID]int
	relayUpgradeNext  map[peer.ID]time.Time
	// relayUpgradeLastDirect records when a peer last held a direct connection.
	// The upgrade loop uses it to tell a genuinely new candidate apart from one
	// whose direct path keeps falling back to relay. Guarded by relayOnlyMu.
	relayUpgradeLastDirect map[peer.ID]time.Time
	// relayCtrlSyncAt records the last time the relay-control reconciler kicked
	// a control-plane sync (SeqSync + Meta) for a relay-only peer, so it can
	// apply a per-peer cooldown instead of re-triggering every tick.
	relayCtrlSyncAt sync.Map
	// webRTCSignalInFlight guards concurrent WebRTC signaling attempts per peer
	// (one in-flight upgrade per peer, mirroring relayOnlyUpgrade's dedup).
	webRTCSignalInFlight sync.Map
	// webRTCSignalFailAt records the earliest time a failed WebRTC signaling
	// attempt may be retried for that peer (simple backoff, rechecked by the
	// relay-upgrade loop).
	webRTCSignalFailAt sync.Map
	// webRTCSignalStatus is the last WebRTC signaling outcome per peer
	// ("up" | "failed" | "down"), surfaced to the WebUI. Missing means never
	// attempted (or disabled).
	webRTCSignalStatus sync.Map
	// webrtcSignalConns tracks active signaled WebRTC connections (outside the
	// libp2p swarm) so isDirectlyConnected, Disconnect teardown, and Node.Close
	// account for them properly.
	webrtcSignalConnsMu sync.Mutex
	webrtcSignalConns   map[peer.ID]*webrtcSignalConn
	// webrtcSignalClosing is guarded by webrtcSignalConnsMu. It closes the
	// registration gate before shutdown snapshots active connections.
	webrtcSignalClosing bool
	// webrtcSignalAcceptWG tracks AcceptStream loops independently of n.wg;
	// inbound signal handlers can register loops while n.wg.Wait is starting.
	webrtcSignalAcceptWG sync.WaitGroup
	webrtcSignalSeq     atomic.Uint64
	bootQUICTried       sync.Map
	// relayControlHealth tracks failed relay-control handshakes per final target.
	// It separates a candidate route from a verified working path and applies a
	// target-level cooldown after repeated Circuit Relay ACL denials.
	relayControlHealthMu sync.Mutex
	relayControlHealth   map[peer.ID]relayControlFailureState
	ctx                  context.Context
	cancel               context.CancelFunc
	wg                   sync.WaitGroup
	// dhtBootstrapOnce defers DHT bootstrap until a configured discovery peer
	// is connected, avoiding retries against an empty routing table.
	dhtBootstrapOnce sync.Once
	// Peek-map listener state belongs to a Node instance. Package-level sync.Map
	// values made separate Nodes in the same process share streams and
	// in-flight-open markers keyed only by peer.ID.
	peekMapListeners sync.Map
	peekMapOpening   sync.Map

	// closeOnce makes Close idempotent; it can be invoked from the signal
	// handler, the tray UI and the web shutdown endpoint concurrently.
	closeOnce sync.Once

	// --- Roam (network interface change) handling ---
	// netMon watches OS link/address changes; roamDeb coalesces them into a
	// debounced reconcile that re-binds libp2p listeners to the current NIC
	// set and refreshes the cached egress interface. Long-lived listen sockets
	// are rotated (not restarted), so in-flight peer connections survive a roam.
	netMon            NetMon
	roamDeb           *roamDebouncer
	roamCancel        context.CancelFunc
	parsedListenAddrs []multiaddr.Multiaddr
	parsedListenMu    sync.Mutex

	// Bounded dispatch worker pool to prevent unbounded goroutine explosion
	// in the TAP-to-P2P forwarding path (was root cause of 75% ICMP packet loss).
	dispatchCh        chan dispatchTask
	dispatchDropCount uint64 // atomic: number of frames dropped due to full channel
	// relayFallbackSem bounds concurrent relay-onFail fallback goroutines.
	// A single drainAll can trigger up to relayPoolMaxQueue (128) onFail calls,
	// each of which would otherwise spawn an unbounded goroutine that calls
	// SendToPeer. Four concurrent fallbacks is enough to cover normal burst
	// recovery without starving dispatch workers; excess frames are dropped.
	relayFallbackSem chan struct{}

	// ACL hit/drop counters — see acl_stats.go. nil when the firewall is
	// disabled (NewNodeWithTAP always initialises one for consistency, but
	// tests / future callers may opt out).
	aclStats *ACLStats

	// Protect against rapid transport churn: tracks whether we saw a direct
	// (non-relay) connection.  DisconnectedF consults this to avoid purging
	// peer state when only a stray relay transport drops.
	directConnected   map[peer.ID]bool
	directConnectedMu sync.Mutex

	// Tracks monotonically increasing connection generation per peer so delayed
	// DisconnectedF debounce purges never wipe out a fresh reconnection.
	connGenCounter  atomic.Uint64
	// peerTelemetryMu linearizes Echo-probe publication against peer retirement
	// and connection-generation changes. Probe completion holds RLock through
	// its telemetry write; retirement/ConnectedF hold Lock while advancing gen.
	peerTelemetryMu sync.RWMutex
	peerTelemetryGenerations sync.Map // peer.ID -> uint64; independent of disconnect debounce
	connGenerations sync.Map // peer.ID -> uint64

	// Guards broadcastLSA so the periodic ticker and the on-connect immediate
	// trigger do not race on shared Node state (Collector/Config).
	lsaMu sync.Mutex

	// Ping-pong keepalive: fail counts for each peer. Copy-on-write
	// atomic.Pointer[map[peer.ID]*atomic.Int32] — the per-frame reset
	// (resetPingPongFailCountForPeer, called from handleStream for EVERY inbound
	// frame) must not take a global lock: read the published snapshot lock-free
	// and Store(0) on the per-peer counter. Structural changes (first entry
	// publish, cleanup deletes) take pingPongFailMu and republish a new map,
	// mirroring the peerLastRx / perPeerObf pattern.
	pingPongFailCount atomic.Pointer[map[peer.ID]*atomic.Int32]
	pingPongFailMu    sync.Mutex // structural (CoW) changes only; never taken per frame

	// mpRepairNext is the per-peer gate for re-dialing a direct path that was
	// dropped (silent death / QUIC idle timeout / write failure). Once the path's
	// connection is closed it leaves ConnsToPeer and is never re-opened by
	// EnsureStreamsOnAllConns (which only walks EXISTING connections), so without
	// this the multipath path count decays until the peer happens to reconnect.
	// Keyed by peer.ID; protected by mpRepairMu. A successful repair or a peer
	// with no missing path is re-armed far in the future, a failed dial soon.
	mpRepairMu   sync.Mutex
	mpRepairNext map[peer.ID]time.Time

	// peerRTT keeps bounded, source-labelled REAL probe outcomes for WebUI
	// telemetry.  Routing may still need an internal cost before the first
	// measurement, but that estimate is never stored here or exposed as RTT.
	peerRTTMu sync.RWMutex
	peerRTT   map[peer.ID]*peerRTTState

	// tapICMPEchoPending correlates the local OS' real ICMP echo requests read
	// from TAP with replies returning from the overlay.  Unlike libp2p control
	// pings, these samples include the exact queues and TAP data path seen by a
	// user's `ping 10.x.x.x` command.
	tapICMPEchoMu      sync.Mutex
	tapICMPEchoPending map[tapICMPEchoKey]time.Time

	// Reconnect cooldown per peer to prevent rapid-fire reconnect loops on send failures
	lastReconnectTime map[peer.ID]time.Time

	// Per-node single-flight dial state. Package-global state made two Node
	// instances in one process wait on each other's connection attempts.
	dialingMu   sync.Mutex
	dialingDone map[peer.ID]chan struct{}

	// Normal overlay->TAP writes are copied into pooled, owned buffers and
	// drained by one dedicated writer. Receive handlers therefore do not all
	// block on the native TAP syscall / tapWriteMu under multi-stream load.
	tapWriteCh chan tapWriteJob

	// Urgent TAP write path: frames flagged urgent (e.g. TAP-probe echo
	// replies during diagnostics) stay separate so diagnostics are not starved
	// behind the normal writer backlog.
	urgentWriteCh chan []byte
	// tapWriteMu serializes every kernel TAP injection.  The dedicated normal
	// writer removes hot-path contention; this lock still safely arbitrates its
	// writes with rare synchronous control / urgent writes.
	// boundary prevents stream handlers, relay delivery, metadata announcements,
	// and diagnostics from concurrently writing to the same native TAP fd.
	tapWriteMu sync.Mutex

	// tapFragID supplies the IPv6 Fragment header identification when tapWrite
	// re-fragments an oversized frame to fit the device MTU (see tapWriteOversized).
	// A monotonic counter keeps the ID unique per source, as RFC 8200 requires.
	tapFragID atomic.Uint32

	// urgentDispatchCh is the symmetric priority queue for the SEND side:
	// time-critical P2P frames (e.g. TAP-probe requests) are queued here and
	// drained ahead of the normal dispatchCh so they reach the overlay first
	// instead of waiting behind a backlog of ordinary TAP egress frames.
	urgentDispatchCh chan dispatchTask

	// TAP-probe reply capture. ProbeTapForward dispatches a real ICMP echo
	// request over the overlay to the peer's TAP device and then waits for the
	// echo *reply* to come back through THIS node's real TAP device (peer OS
	// answers -> peer TAP -> overlay -> our TAP -> tapReadLoop -> here). The
	// read loop hands matching frames to probeReplyCh. probeActive is an atomic
	// guard so the cheap ICMP-parse in maybeDeliverProbeReply only runs while a
	// probe is actually in flight (no per-frame cost when idle). probeMu
	// serialises concurrent probes so they never steal each other's replies.
	probeReplyCh chan []byte
	probeActive  int32
	probeMu      sync.Mutex

	// TAP-probe peer-side ACK channel (方案 B). When the peer detects our probe
	// request frame at its TAP write boundary it sends an out-of-band
	// control-plane ack so we can tell "frame reached peer TAP but OS didn't
	// answer" apart from "frame never arrived". The channel carries a
	// tapProbeAckFlag* diagnostic: whether the frame's dst IP matched the peer's
	// own TAP IP when it was written into the peer's TAP device (0 = older peer
	// build without the flag). probeAckToken/probeAckSeq form the per-probe
	// matching token (accessed atomically so the stream-handler goroutine can
	// read the token without racing the prober goroutine that writes it under
	// probeMu).
	probeAckCh    chan uint8
	probeAckToken uint64
	probeAckSeq   uint64

	// Deferred peer-side probe acks (方案 B): acks for probe requests detected
	// on the RX path, held until the frame is written into the local TAP so the
	// ack means "delivered to the kernel" (see deferredProbeAck).
	deferredProbeAcksMu sync.Mutex
	deferredProbeAcks   []deferredProbeAck

	reconnectTimeMu sync.Mutex

	// Persistent relay stream pool — one long-lived OverlayRelayProtocolID
	// stream per relay hop, eliminating per-frame stream open handshakes.
	relayPool *relayStreamPool

	// relayRR rotates the STARTING relay hop for multi-relay round-robin
	// distribution (see relayHopsForTarget / sendToPeerViaRelayHops), so frames
	// to a relay-only target spread across every eligible hop instead of always
	// hammering the first one. Monotonic; only the low bits select a hop index.
	relayRR atomic.Uint64

	// relayDiag counts frames dropped at each TAP-frame transit choke point
	// (see relay_diag.go). Always non-nil once the node is built.
	relayDiag *RelayDiag

	// bootRelayConns holds the persistent boot-relay uplink to each connected
	// boot (relay-over-backbone). Frames addressed to a peer that is not
	// directly connected and has no overlay-relay hop are wrapped in a
	// routing.PackBootRelayFrame envelope and written to the uplink of a
	// connected boot, which bridges them to the destination across the boot
	// backbone. Guarded by bootRelayMu. bootRelayNetID is the node's own
	// network ID (SHA-256 over the PSK domain separator and canonical key bytes;
	// see routing.NetworkIDFromPSK), attached in-band to every boot-relay
	// envelope so the destination boot can enforce PSK isolation.
	bootRelayMu    sync.Mutex
	bootRelayConns map[peer.ID]*bootRelayConn
	// bootRelayStarted records boots for which the uplink goroutine has been
	// spawned, so reconnects do not spawn duplicates (the uplink self-heals).
	// The value is the owning loop's generation taken from bootRelayUplinkGen:
	// the loop retires its own slot after a sustained absence, and the
	// generation stops a stale loop from deleting the entry a fresh loop just
	// wrote when a boot reconnects in between.
	bootRelayStarted   map[peer.ID]uint64
	bootRelayUplinkGen atomic.Uint64
	// bootRelayBlacklist marks boots whose relay-over-backbone uplink could NOT
	// be established after repeated attempts — almost always because the "boot"
	// is actually a plain node (no /p2ptap/boot-relay/1.0.0 handler) mistakenly
	// listed as a bootstrap peer. A blacklisted boot is skipped by
	// relayHopForTarget / canEgressToPeer so frames fall through to a working
	// overlay-relay hop or direct path instead of being silently dropped on
	// every single frame. Entries auto-expire (bootRelayBlacklistTTL) so a boot
	// that later comes up is retried.
	bootRelayBlacklist   map[peer.ID]time.Time
	bootRelayBlacklistMu sync.Mutex
	// overlayRelayBlacklist marks overlay-relay HOPS (mesh peers that speak
	// OverlayRelayProtocolID and are used as relay next-hops) whose relay stream
	// could not be opened or kept stalling after repeated attempts. Unlike the
	// boot-relay blacklist (which targets boots), this targets ordinary mesh
	// relay peers; a stalled one would otherwise pin its per-hop write queue full
	// and silently drop every frame routed through it while relayHopForTarget
	// keeps re-selecting it. Entries auto-expire (overlayRelayBlacklistTTL) so a
	// hop that recovers is retried. Mirrors bootRelayBlacklist.
	overlayRelayBlacklist   map[peer.ID]time.Time
	overlayRelayBlacklistMu sync.Mutex
	// peerLastRx records the last time we received ANY inbound frame (relayed
	// or direct) from a peer. It is the only local signal for RETURN-path
	// liveness in an asymmetric-routing mesh (each node selects its outbound
	// and return paths independently, so a healthy outbound path proves nothing
	// about whether the peer can route frames back). Used by the ping-pong
	// probe to distinguish "outbound dead" from "return dead at the peer".
	//
	// PERF: copy-on-write map of per-peer atomic unix-nano timestamps. The
	// previous shape (map[peer.ID]time.Time guarded by a global RWMutex) took a
	// GLOBAL write lock on EVERY inbound frame from EVERY peer, serialising all
	// receive goroutines against each other — the cost grew with both pps and
	// peer count. Now the per-frame path is one atomic load of the map pointer
	// plus an atomic store on that peer's own counter: no global lock, no
	// allocation. Only inserting or removing a peer (rare) copies the map under
	// peerRxMu, matching the perPeerObf copy-on-write pattern already used here.
	peerLastRx atomic.Pointer[map[peer.ID]*atomic.Int64]
	peerRxMu   sync.Mutex // structural (CoW) changes only; never taken per frame

	// relayHopRx records the last time a peer CARRIED an inbound relay frame to
	// us (i.e. appeared as the remotePeer/hop on an overlay-relay stream that
	// delivered a frame we received or forwarded). This is the correct
	// return-path-liveness signal for a RELAY HOP used as a next-hop by
	// relayStreamPool: peerLastRx only updates for frames that ORIGINATE at a
	// peer, so a pure-forwarding hop that relays traffic on behalf of remote
	// origins never updates its own peerLastRx — checking it would mis-clear the
	// pool's failure streak for a hop that is genuinely dead. Same CoW shape as
	// peerLastRx (per-peer atomic, no global lock on the per-frame path).
	relayHopRx   atomic.Pointer[map[peer.ID]*atomic.Int64]
	relayHopRxMu sync.Mutex // structural (CoW) changes only; never taken per frame

	// peerRxTransport records HOW the last inbound frame from each peer arrived
	// (transport label + overlay hop). It is the return-side twin of
	// describeTransportPath — see peer_rx_transport.go for why the two must be
	// tracked separately in an asymmetric-routing mesh. Same CoW shape as
	// peerLastRx.
	peerRxTransport   atomic.Pointer[map[peer.ID]*rxTransportInfo]
	peerRxTransportMu sync.Mutex // structural (CoW) changes only; never taken per frame

	// peerLastUnicastRx records the last time we received a UNICAST data frame
	// (dstMAC not broadcast/multicast) from a peer. The ping-pong reconnect
	// quiet window previously consulted peerLastRx, which ANY inbound frame
	// updates — including ARP/NDP floods and relay-carried traffic. A peer whose
	// unicast return path was dead but that trickled one broadcast frame per
	// window stayed immune to reconnect forever. Same CoW shape as peerLastRx.
	peerLastUnicastRx atomic.Pointer[map[peer.ID]*atomic.Int64]
	peerUnicastRxMu   sync.Mutex // structural (CoW) changes only; never taken per frame
	// ppInFlight guards against probing the same peer twice concurrently. The
	// keepalive tick no longer blocks on all probes finishing (a slow batch used
	// to stretch the next detection interval by up to a full probe budget), so
	// a straggler from tick N can still be running when tick N+1 fires; a second
	// concurrent probe would double-count echo failures for one dead peer.
	ppInFlightMu sync.Mutex
	ppInFlight   map[peer.ID]bool
	// dialFailAddrs records the direct multiaddrs (rendered strings) that the
	// most recent failed dial to a peer actually attempted, with timestamps.
	// Every dialInParallel call refreshed the peerstore TTL of its input
	// addresses to 1h, so a stale address kept being dialled — first, inside
	// every 15s budget — for up to an hour after it stopped working. Marked on
	// a fully-failed dial, honoured by filtering for dialAddrFailTTL, cleared on
	// success and whenever fresh addresses are learned. Guarded by
	// dialFailAddrsMu.
	dialFailAddrs   map[peer.ID]map[string]time.Time
	dialFailAddrsMu sync.Mutex

	// peerStall records peers whose last stream write hit the write deadline,
	// so dispatch workers can skip them briefly instead of blocking. See
	// markPeerStalled in node_dispatch.go for why this protects global
	// throughput. Written only on timeout (rare); read once per egress task.
	peerStall sync.Map // peer.ID -> time.Time (last stall)

	// peerIDStrs caches the base58 rendering of peer IDs for per-frame callers
	// (RecordRxSeq / checkACL / CaptureFrameWithPeers). See peer_idstr.go —
	// pid.String() costs ~933ns and 2 allocs, and the receive path must not pay
	// that on every frame. Control paths may still call pid.String() directly.
	peerIDStrs peerIDStrings
	// peerObservedTapMAC records the RAW source MAC we actually received on
	// inbound frames from p, captured BEFORE the metadata-TapMAC normalization
	// in node_streams.go. Comparing it against p's advertised TapMAC (from peer
	// metadata) exposes a "broadcast-vs-actual MAC mismatch" — a frequent cause
	// of silent TAP data-path breaks (the probe frame is addressed to the
	// advertised MAC the peer's OS never answers at).
	peerObservedTapMAC map[peer.ID]net.HardwareAddr
	// peerTapProbe records the outcome of the most recent genuine end-to-end TAP
	// forwarding probe (ProbeTapForward) toward p. A recent PASS means p's TAP
	// device is genuinely up and answering; a recent FAIL means p's TAP path is
	// broken. This lets the WebUI surface "peer TAP up/down" without an operator
	// visiting the peer machine. Zero value => probe never run (unknown).
	peerTapProbe   map[peer.ID]tapProbeOutcome
	peerProbeMu    sync.RWMutex
	bootRelayNetID string
	// bootRelayCtrlMu guards bootRelayCtrlStreams. bootRelayCtrlStreams maps a
	// per-conversation convID to the multiplexed control stream simulator that
	// tunnels the inner control protocol (SeqSync / LSA / Meta / Echo) over the
	// boot-relay uplink. Each openControlStream call mints a fresh convID, so the
	// leader's handshake and a follower's rekeyReq nudge (same peer, same proto)
	// never share a byte pipe. It is how NAT'd peers complete their handshake
	// with a relay-only peer whose only path is the boot-relay.
	bootRelayCtrlMu      sync.Mutex
	bootRelayCtrlStreams map[string]*bootRelayCtrlStream

	// muxEngine is the unified control-channel multiplexer. It replaces the
	// three separate lsaStreamPool instances with a single engine that
	// multiplexes all control protocols onto one stream per peer. The old
	// lsaPool/metaPool/echoPool are kept as fallback for legacy peers that
	// don't support the mux protocol.
	muxEngine *muxEngine

	lsaPool  *lsaStreamPool
	metaPool *lsaStreamPool
	echoPool *lsaStreamPool

	// lastLSAJSON caches the JSON of the last broadcast LSA so we can skip
	// re-broadcasting when the topology/identity is unchanged (gossip throttle).
	lastLSAJSON        []byte
	lastLSABroadcastAt time.Time
	lastLSAMu          sync.Mutex

	// lsaSeq is the SINGLE source of monotonically increasing LSA sequence
	// numbers for this node. It MUST be shared by every broadcastLSA call site
	// (periodic ticker + on-connect/on-disconnect force pushes).
	//
	// History (real bug): the ticker used a local counter starting at 1 while
	// the force-push sites used time.Now().UnixNano() (~1.7e18). Router.ProcessLSA
	// rejects lsa.Seq <= lastSeq, so the first force push poisoned the peer's
	// seqMap and made EVERY subsequent periodic LSA look stale. Because
	// Router.lastUpdated[origin] is only refreshed by an ACCEPTED LSA, and
	// CleanStaleNodes(60s) purges anything not refreshed within 60s, the whole
	// mesh dropped that origin from its topology graph ~60s after any
	// connect/disconnect event — silently breaking multi-hop routing until the
	// purge deleted seqMap and a later LSA got re-accepted (a 60s flap loop).
	lsaSeq atomic.Uint64

	// lsaCache retains the last ACCEPTED link-state payload per origin so a
	// newly connected peer can be handed a full topology snapshot immediately
	// instead of waiting for every other origin's LSA content to change.
	//
	// Without this, a node joining an established mesh only receives our OWN
	// LSA on connect, so it learns our links but never the links of peers two
	// or more hops away — i.e. a static-peer-only node (no bootstrap) could not
	// converge on the full graph and had no next-hop for distant peers.
	lsaCache   map[peer.ID]*routing.LinkStatePayload
	lsaCacheMu sync.RWMutex

	// discoveredBoots tracks boot nodes we attached to because they were
	// announced over a federated boot backbone (as opposed to being configured
	// in BootstrapPeers). Used both for idempotency and to cap how many extra
	// boots one node will join (maxDiscoveredBoots).
	discoveredBoots sync.Map // peer.ID -> struct{}

	// peekMapOrigin records, per peer, which boot rebroadcast its announcement
	// and how many boot-backbone hops it crossed — the cluster-membership data
	// the topology view needs but the link-state graph cannot express.
	peekMapOrigin sync.Map // peer.ID -> peekMapOrigin

	// startTime records when the node was created, used for uptime calculation
	// in metadata exchange.
	startTime time.Time
	// localReachability is updated only from libp2p's stateful AutoNAT event.
	// Zero is ReachabilityUnknown, so startup never claims public reachability
	// before an inbound dial-back has actually verified it.
	localReachability atomic.Int32

	// nodeName is the resolved display name (auto → hostname).  Cached locally
	// because the Collector interface no longer exposes a readable NodeName field.
	nodeName string
	// activePeers caches the last pushed PeerInfoDTO slice so node-internal
	// lookups (PeekPeerID, resolvePeerIDByName) do not need to read back from
	// the Collector interface.  Protected by activePeersMu.
	activePeersMu sync.RWMutex
	activePeers   []observer.PeerInfoDTO

	// perPeerBytes tracks local sent/received bytes per peer for accurate
	// per-peer speed display in the WebUI mesh topology.  Atomic counters
	// keep the datapath lock-free; BuildPeerStats snapshots deltas periodically.
	perPeerBytesMu sync.RWMutex
	perPeerLastTx  map[peer.ID]uint64 // snapshot of total bytes sent to peer at last speed calc
	perPeerLastRx  map[peer.ID]uint64 // snapshot of total bytes received from peer at last speed calc
	perPeerTxSpeed map[peer.ID]uint64 // computed tx speed (bytes/sec) toward peer
	perPeerRxSpeed map[peer.ID]uint64 // computed rx speed (bytes/sec) from peer

	// Hot-path atomic per-peer byte counters (sync.Map avoids global lock).
	peerTxBytes sync.Map // peer.ID → *atomic.Uint64 (total bytes sent TO peer)
	peerRxBytes sync.Map // peer.ID → *atomic.Uint64 (total bytes received FROM peer)

	// rxReorderEnabled forces the receive-side reorder buffer on for every peer.
	// It tracks transport_strategy=="multipath" AND is refreshed on config hot
	// reload, so switching the strategy takes effect on the next inbound frame
	// instead of requiring a restart. It is only a DEFAULT, not a gate: a peer
	// that is observed delivering frames out of counter order arms its own
	// queue anyway (see rxReorderQueue.pushProbe), because multipath has to be
	// configured on the SENDING side only. When it is false and no peer has
	// reordered yet, the inbound path pays two atomic loads per frame.
	rxReorderEnabled atomic.Bool
	// rxReorder is the per-peer reorder buffer (peer.ID → *rxReorderQueue),
	// created lazily on the first inbound frame from a peer.
	rxReorder sync.Map
	// rxReorderWindow and rxReorderDelayNs are atomic because hot reload can
	// change them while rxReorderFor reads them on the inbound path.
	rxReorderWindow  atomic.Int32
	rxReorderDelayNs atomic.Int64

	// pathRx attributes accepted inbound TAP payload to the path it arrived on
	// (pathKey → *pathRxCounters), for the per-path telemetry breakdown.
	pathRx sync.Map
	// pathProbeRx stores control-plane return-path evidence separately from TAP
	// payload counters. Its entries are independently aged and safely reclaimed.
	pathProbeRx    sync.Map // pathKey -> *pathProbeState
	pathProbeSweep atomic.Uint64
	// pathTx attributes successfully-written outbound TAP payload to the path it
	// was sent on (pathKey → *pathTxCounters). Symmetric with pathRx and keyed by
	// the same path string, so a link keeps its cumulative counters across stream
	// reconnects (a stream object is ephemeral; a path is not).
	pathTx sync.Map
	// relayPathKeys caches the synthetic "overlay-relay://<id>" /
	// "boot-relay://<id>" path keys per hop — see relayPathKeyCache in
	// path_telemetry.go. The base58 render used to run once per relayed frame.
	relayPathKeys relayPathKeyCache
	// overlayRelayCapable caches the CONFIRMED SupportsProtocols answer per
	// peer (see supportsOverlayRelay): the peerstore lock + protocol-slice
	// allocation used to run inside the per-frame hop scan. Cleared in
	// removePeerObf so a reconnected peer re-identifies.
	overlayRelayCapable sync.Map
	// relayHopsCache memoizes relayHopsForTarget per target for
	// relayHopsCacheTTL: the full computation walks every libp2p connection
	// plus the peerstore per frame for relay-only peers. Consumer-side Submit
	// gating (blacklist / stream-dead fast-fail with hop failover) tolerates
	// the staleness; the ensureRelayAuth nudges inside the computation run at
	// most once per TTL instead of per frame. Guarded by relayHopsMu.
	relayHopsMu    sync.Mutex
	relayHopsCache map[peer.ID]relayHopsEntry
	// routeFallbackMemo memoizes the overlayRoute graph-recompute fallback
	// (INCLUDING misses) per (target, previous, budget) for routeMemoTTL — a
	// degraded peer used to pay a per-frame graph search. The memo stores the
	// raw computed route; liveness (usable()) is re-evaluated on every read.
	// Guarded by routeMemoMu.
	routeMemoMu       sync.Mutex
	routeFallbackMemo map[routeMemoKey]routeMemoEntry

	// lastPeerSpeedCalc records the timestamp of the previous per-peer speed
	// snapshot (taken inside updateWebCollectorState, which runs on a 10s ticker).
	// Used to divide byte deltas by the REAL elapsed interval so the displayed
	// speed is an accurate bytes/sec value.
	lastPeerSpeedCalc time.Time
	lastPeerSpeedMu   sync.Mutex

	// fragRX reassembles tunnel-level fragments of obfuscated TAP frames so
	// large frames can traverse the QUIC path MTU without IP fragmentation.
	fragRX *fragReassembler

	// obfKeyPair is the node's long-lived ECDH(P256) key pair used for identity
	// display (Fingerprint) and as the fallback when per-handshake ephemeral keys
	// are unavailable. Per-peer AEAD keys are now derived from ONE-SHOT ephemeral
	// keys (minted locally per handshake and passed straight into negotiateObfWithPeer,
	// NOT stored in a shared per-peer slot) so that compromising a node later
	// cannot decrypt past traffic (perfect forward secrecy). nil only when
	// encryption is disabled.
	obfKeyPair *obfuscate.ObfKeyPair
	// rekeyPeers guards ALL (re)key handshakes for a peer — both the proactive
	// per-peer rotation (TX-path nonce-counter-window check) and the reactive
	// self-heal (lost reciprocal-ready / sustained decrypt failures). Exactly
	// one re-key round is ever in flight per peer, which is what stops two
	// concurrent handshakes from producing mismatched keys and a permanent
	// decrypt-fail loop. The leader election (isResyncLeader) further ensures
	// only the leader ever initiates, so this guard plus the leader check
	// together prevent the storm.
	rekeyPeers sync.Map
	// handshakeMu serialises ALL SeqSync handshakes (initiator AND responder)
	// per peer. Without this, two concurrent libp2p connections to the same peer
	// (e.g. DIRECT + CIRCUIT-RELAY) can each drive handleSeqSync →
	// negotiateObfWithPeer independently, overwriting the per-peer cipher slot
	// with different ECDH generations — producing the exact "ring=N fundamentally
	// divergent key" symptom where neither side's txKey matches the other's rxKey.
	// The rekeyPeers map above only guards the initiator side (triggerPeerRekey);
	// this map covers BOTH roles so a responder on a relay connection cannot race
	// with an initiator on a direct connection.
	handshakeMu sync.Map // peer.ID → *sync.Mutex
	// cachedHandshakeEph caches the one-shot ephemeral ECDH key pair used for the
	// CURRENT (re)handshake round with each peer. Every retry within a round and
	// every self-heal re-sync REUSES the same pair instead of minting a fresh one,
	// which makes the negotiated per-peer cipher DETERMINISTIC for the round: no
	// matter which attempt's ack finally gets through a lossy circuit-relay, both
	// sides derive the SAME key and therefore can never land on divergent cipher
	// generations. This is the direct fix for the "Rx 100% decrypt-fail,
	// rxKeyFP constant, ring=N, fundamentally divergent key" outage, which was
	// caused by the responder committing a NEW generation on every ack-send while
	// the initiator (whose ack-reads were being dropped) stayed pinned to one —
	// the two ends forever disagreed on the generation. The cache is cleared by
	// clearCachedHandshakeEph once the round completes (both ready exchanged) or
	// the peer disconnects, so the next rotation still mints a FRESH key (PFS).
	cachedHandshakeEph   map[peer.ID]*obfuscate.ObfKeyPair
	cachedHandshakeEphMu sync.Mutex
	// obfAuthSticky remembers per peer whether an AUTHENTICATED (identity-signed)
	// key exchange has ever been observed with that peer. Once set it never
	// clears — deliberately NOT deleted on disconnect, unlike the per-connection
	// per-peer state — so a peer that has already advertised SeqSyncMsg.HandshakeVer
	// cannot later drop it and silently fall back to an unauthenticated key
	// exchange on a fresh connection. It does NOT cover a peer that has never
	// advertised the version (a hop can strip version and signature together);
	// that window is Obfuscation.RequireAuthKeyExchange's to close. One bool per
	// peer ID ever seen; see seqsync_auth.go for the exact scope.
	obfAuthSticky sync.Map // peer.ID -> bool
	// handshakeFingerprint is the fingerprint of the most recent ephemeral key
	// actually used in a completed handshake. Exposed via ObfFingerprint so the
	// WebUI (and operators) can confirm every (re)connection negotiated a FRESH
	// key — the visible proof that per-handshake forward secrecy is in effect.
	handshakeFingerprint atomic.Pointer[string]
	// perPeerObf holds the negotiated obfuscation/encryption state per peer,
	// established at handshake time. A missing entry means no encryption was
	// negotiated (plaintext obfuscation only).
	//
	// Hot-path access (every TX/RX packet) reads it via an atomic.Pointer with
	// copy-on-write: the table is replaced as a whole on handshake changes
	// (rare) and read lock-free on the data path, so per-packet encryption adds
	// zero mutex contention. peerObf() returns the *PeerObf directly so callers
	// read negotiated/cipher in a single atomic load.
	perPeerObf atomic.Pointer[map[peer.ID]*PeerObf]
	// rxKeyGrace retains the just-cleared RX cipher for a briefly-disconnected
	// peer so that frames still in flight on a LINGERING old connection — where
	// the peer had not yet torn down its previous session and keeps sealing with
	// the previous key for a few seconds after we cleared ours — can still be
	// decrypted on the post-clear re-handshake instead of being dropped.
	// negotiateObfWithPeer seeds it into prevRxCipher when a fresh (re)connection
	// negotiates after a clear. Entries carry a short TTL and are ignored once
	// expired, so we never hold a stale key as a fallback indefinitely.
	rxKeyGrace sync.Map // peer.ID -> *rxGraceKey
	// peerReady records, per peer, whether the mutual "ready" handshake has
	// completed: both sides have finished ECDH + SeqSync key exchange AND have
	// exchanged a reciprocal ready acknowledgement. TAP application data is only
	// transmitted to a peer once it is marked ready, so neither side ever sends
	// an encrypted frame before the other has a cipher to open it (this closes
	// the handshake-window race that previously produced spurious "Decrypt Fail"
	// states). Cleared on disconnect alongside the cipher.
	peerReady sync.Map // peer.ID -> *atomic.Bool
	// Hot-path atomic per-peer frame decryption counters, used to derive the
	// WebUI "data flow" stage (ConnState stage 4). sync.Map avoids a global lock
	// on the RX path. peerRxDecryptOK = frames decrypted successfully;
	// peerRxDecryptErrs = frames that failed AEAD authentication. The remotePeer
	// keyed here is the actual frame source (for relayed traffic this is the relay
	// hop, not the final destination peer).
	peerRxDecryptOK   sync.Map // peer.ID → *atomic.Uint64
	peerRxDecryptErrs sync.Map // peer.ID → *atomic.Uint64
	// peerRxDecryptRecentErrs is a *reset-on-success* window: a success zeroes it
	// for that peer. Unlike the cumulative counters above, it never sticks a lone
	// historical handshake-window failure onto the connection state — the UI only
	// reports Decrypt Fail when the peer is *still* actively failing right now.
	peerRxDecryptRecentErrs sync.Map // peer.ID → *atomic.Uint64
	// decryptResyncCooldown rate-limits the self-healing SeqSync re-handshake
	// triggered by sustained decryption failures, so a transient key desync
	// cannot spawn a resync storm. peer.ID → time.Time of the last resync kick.
	decryptResyncCooldown sync.Map
	// peerDedupDesyncErrs is the reset-on-success window for dedup-side desyncs
	// (frames that decrypt fine but are rejected for a stale epoch or a
	// far-behind counter). It exists because the decrypt-fail window is invisible
	// to those: a desynced peer's frames decrypt successfully, so they reset the
	// decrypt counter to zero and hide the problem entirely. See
	// maybeResyncOnDedupDesync. peer.ID → *atomic.Uint64.
	peerDedupDesyncErrs sync.Map
	// rekeyReqCooldown rate-limits the follower→leader rekeyReq nudge so a burst
	// of decrypt failures cannot spam the leader with rekey requests. peer.ID →
	// time.Time of the last nudge sent.
	rekeyReqCooldown sync.Map
	// rekeyEscalation marks a follower that is currently waiting out its NAT
	// fallback window before escalating to a self-initiated handshake. Prevents
	// stacking multiple escalation timers for the same peer. peer.ID → struct{}.
	rekeyEscalation sync.Map
	// lastRekeySuccess records, per peer, the wall-clock time the last reactive
	// or connect-time (re)key handshake *converged*. Used to suppress a re-key
	// storm: right after a converge, in-flight frames encrypted with the
	// PREVIOUS key are still arriving and would otherwise re-trigger a re-key,
	// oscillating the link. We keep quiet for settleWindow (see
	// maybeResyncOnDecryptFail) unless failures clearly indicate a real
	// divergence. peer.ID → time.Time.
	lastRekeySuccess sync.Map

	// seqsyncHandshakeStart records, per peer, the wall-clock time we began a
	// SeqSync handshake (first SyncSeqToPeer call for this peer since it became
	// ready/unknown). Used to compute handshake convergence latency: how long it
	// took from "we tried to set up crypto" to "the link is usable" — a useful
	// operator signal for relay/NAT flakiness.
	seqsyncHandshakeStart sync.Map // peer.ID → time.Time
	// seqsyncConvergeMs records, per peer, the measured convergence latency in
	// milliseconds once the handshake completed (markPeerReady). 0 means unknown.
	seqsyncConvergeMs sync.Map // peer.ID → *atomic.Uint64

	// protoTracker encapsulates lock-free atomic packet/byte counters and event
	// telemetry for every protocol channel (Data, SeqSync, LSA, PeekMap, etc.).
	protoTracker *ProtocolTrafficTracker

	// relayCtrlInflight counts currently-handling RelayCtrlProtocolID streams.
	// It is a resource-discipline guard, not an auth check: handleRelayCtrl runs
	// the anti-spoof gate after the header read, but a peer that opens hundreds
	// of streams and never writes the header would still pin one goroutine (and
	// one 4 KiB header buffer) per stream forever. relayCtrlInflightMax is the
	// ceiling; see handleRelayCtrl in relay_ctrl.go.
	relayCtrlInflight atomic.Int64

	// peekMapInflight counts currently-handling PeekMapProtocolID streams. Same
	// resource-discipline pattern as relayCtrlInflight; see peekMapInflightMax
	// and the comment on PeekMapMsgMaxBytes in meta.go.
	peekMapInflight atomic.Int64

	// manuallyAuthSubnets tracks subnets dynamically authorized via the WebUI
	// so users can enable routing to an advertised subnet without editing config.json.
	manuallyAuthSubnetsMu sync.RWMutex
	manuallyAuthSubnets   map[string]bool

	// seenOrigins tracks peer IDs we have seen as origins in LSA or relay
	// frames. The first time an origin is observed it MUST arrive directly
	// (srcPeer == remotePeer) with full TTL; subsequent sightings must come
	// from the origin itself or the peer that first introduced it. This
	// prevents TTL-downgrade bypass where an attacker sets ttl < MaxTTL to
	// skip the first-hop origin check. Entries are cleaned up by a janitor
	// after 5 minutes of inactivity.
	seenOrigins sync.Map // peer.ID string → seenOriginEntry

	// exitRetryMu guards the Exit Node re-apply bookkeeping below. When the
	// active Exit Node peer disconnects (DisconnectedF debounce) the node clears
	// the Exit Node default route to avoid black-holing egress behind a dead
	// peer, but remembers the peer and its gateway TAP IPs so a background loop
	// can re-apply the SAME peer automatically once it reconnects. Without this
	// a single transient transport blip (Android network churn, a brief
	// connection reset, a relay hop hiccup) permanently killed the Exit Node
	// until the operator re-selected it by hand — see exit_retry.go.
	exitRetryMu      sync.Mutex
	exitRetryDesired peer.ID // peer to re-apply, "" when nothing is pending
	exitRetryIP4     string  // captured gateway IPv4 TAP IP for the retry
	exitRetryIP6     string  // captured gateway IPv6 TAP IP for the retry
	exitRetryGen     uint64  // bumped to invalidate a superseded retry loop
}

// seenOriginEntry records when an origin was first observed and which peer
// first introduced it. For subsequent sightings of a known origin, frames
// must come from the origin itself or from the stored source peer — this
// prevents TTL-downgrade forgery where an attacker sends a frame with
// ttl < max claiming a known origin but from a different peer.
type seenOriginEntry struct {
	firstSeen time.Time
	source    string // peer.ID of the peer that first introduced this origin
}

// seenOriginRefreshInterval throttles how often an already-known origin's
// firstSeen is refreshed. firstSeen exists only so the 5-minute reaper below
// forgets origins nobody talks about any more, so one refresh per second is
// indistinguishable from a refresh per frame for retention, while turning a
// per-frame sync.Map Store (which boxes seenOriginEntry into an interface
// value, hence a heap allocation) into nothing for high-rate relay traffic.
// Same pattern as macLastSeenInterval in pkg/switch.
const seenOriginRefreshInterval = time.Second

// admitKnownOrigin validates a LATER sighting of an already-known origin
// carried by remoteStr, shared by the LSA handler and the relay-frame handler
// so the two origin gates cannot drift apart. The carrier must be the origin
// itself or the peer that first introduced it — this is the gate that closes
// the TTL-downgrade bypass where an attacker re-claims a known origin from a
// different carrier.
//
// known is false when srcStr has never been seen: the caller then applies its
// own first-sighting policy. admitted is false with known true when the origin
// is known but this carrier is neither the origin nor its introducer (a hard
// reject). source is the recorded introducer, for diagnostics.
//
// On an admitted sighting the entry's firstSeen is refreshed, throttled to
// seenOriginRefreshInterval, so a still-active origin is not reaped while
// frames keep arriving.
//
// entry.source is deliberately never updated here. Re-pointing it to the
// origin when a direct frame arrives would revoke the first carrier, so a loss
// of the direct path would blackhole every carrier-carried frame for that
// origin until the reaper evicts the entry (up to 5 minutes). The caller's
// gate already admits frames from the origin itself, so nothing is blocked by
// keeping the pin.
func (n *Node) admitKnownOrigin(srcStr, remoteStr string) (admitted, known bool, source string) {
	val, ok := n.seenOrigins.Load(srcStr)
	if !ok {
		return false, false, ""
	}
	entry := val.(seenOriginEntry)
	if remoteStr != srcStr && remoteStr != entry.source {
		return false, true, entry.source
	}
	if time.Since(entry.firstSeen) >= seenOriginRefreshInterval {
		entry.firstSeen = time.Now()
		n.seenOrigins.Store(srcStr, entry)
	}
	return true, true, entry.source
}

func (n *Node) manuallyAuthorizeSubnet(cidr string) {
	n.manuallyAuthSubnetsMu.Lock()
	defer n.manuallyAuthSubnetsMu.Unlock()
	if n.manuallyAuthSubnets == nil {
		n.manuallyAuthSubnets = make(map[string]bool)
	}
	n.manuallyAuthSubnets[cidr] = true
}

func (n *Node) manuallyRevokeSubnet(cidr string) {
	n.manuallyAuthSubnetsMu.Lock()
	defer n.manuallyAuthSubnetsMu.Unlock()
	if n.manuallyAuthSubnets != nil {
		delete(n.manuallyAuthSubnets, cidr)
	}
}

func (n *Node) isSubnetManuallyAuthorized(cidr string) bool {
	n.manuallyAuthSubnetsMu.RLock()
	defer n.manuallyAuthSubnetsMu.RUnlock()
	if n.manuallyAuthSubnets == nil {
		return false
	}
	return n.manuallyAuthSubnets[cidr]
}

// findSubnetGateway finds the advertising peer for a given subnet CIDR and returns its clean gateway IP.
func (n *Node) findSubnetGateway(cidr string) (gw string, pid peer.ID) {
	_, parsedNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return "", ""
	}
	isV4 := parsedNet.IP.To4() != nil

	n.peerMeta.Range(func(key, value any) bool {
		pID, _ := key.(peer.ID)
		if n.Host != nil && pID == n.Host.ID() {
			return true
		}
		meta, ok := value.(PeerMeta)
		if !ok {
			return true
		}
		for _, sub := range meta.AdvertisedSubnets {
			if sub == cidr {
				if isV4 {
					gw = strings.Split(meta.TapIP, "/")[0]
				} else {
					gw = strings.Split(meta.TapIPv6, "/")[0]
				}
				pid = pID
				return false
			}
		}
		return true
	})
	return gw, pid
}

// recordPeerRxDecrypt records the outcome of decrypting a frame from remotePeer.
func (n *Node) recordPeerRxDecrypt(remotePeer peer.ID, ok bool) {
	m := &n.peerRxDecryptOK
	if !ok {
		m = &n.peerRxDecryptErrs
	}
	// PERF: Load-then-LoadOrStore, NOT a bare LoadOrStore. Go evaluates the
	// value argument at the CALL SITE, so `LoadOrStore(k, &atomic.Uint64{})`
	// heap-allocates a counter on EVERY call even though that value is thrown
	// away whenever the key already exists — i.e. on every frame after the
	// first. Loading first makes the steady-state path allocation-free.
	// This runs once per received frame, so the difference is measurable.
	// (Verified equivalent: TestARPPingThreeNode fails identically with and
	// without this form, so it is not the cause of that pre-existing failure.)
	v, loaded := m.Load(remotePeer)
	if !loaded {
		v, _ = m.LoadOrStore(remotePeer, &atomic.Uint64{})
	}
	v.(*atomic.Uint64).Add(1)
	// Recent-window: a success clears the peer's recent error count so an old
	// handshake-window failure can never stick the connection in "Decrypt Fail".
	if ok {
		if rv, ok2 := n.peerRxDecryptRecentErrs.Load(remotePeer); ok2 {
			// PERF: skip the atomic store when it is already zero — that is the
			// overwhelmingly common case, and a pointless write to a shared
			// cache line on every frame costs real time with many peers.
			if c := rv.(*atomic.Uint64); c.Load() != 0 {
				c.Store(0)
			}
		}
	} else {
		rv, loaded := n.peerRxDecryptRecentErrs.Load(remotePeer)
		if !loaded {
			rv, _ = n.peerRxDecryptRecentErrs.LoadOrStore(remotePeer, &atomic.Uint64{})
		}
		rv.(*atomic.Uint64).Add(1)
	}
}

// recordPeerDedupDesync records whether a frame from remotePeer was accepted by
// the dedup window, in the same reset-on-success shape as
// recordPeerRxDecrypt. bad=true is a stale-epoch or far-behind drop; bad=false
// is a normal accept, which zeroes the window so a settled link cannot carry a
// desync forever after a healed one.
//
// A benign SameSeq drop is passed as bad=false on purpose: it is redundant
// multi-path delivery of a frame we already handed to TAP, and counting it as a
// failure would make a healthy redundant-strategy link resync pointlessly.
func (n *Node) recordPeerDedupDesync(remotePeer peer.ID, bad bool) {
	v, loaded := n.peerDedupDesyncErrs.Load(remotePeer)
	if !loaded {
		v, _ = n.peerDedupDesyncErrs.LoadOrStore(remotePeer, &atomic.Uint64{})
	}
	if bad {
		v.(*atomic.Uint64).Add(1)
		return
	}
	// PERF: skip the atomic store when it is already zero, as in
	// recordPeerRxDecrypt — that is the overwhelmingly common case.
	if v.(*atomic.Uint64).Load() != 0 {
		v.(*atomic.Uint64).Store(0)
	}
}

// peerRxDecryptStats returns (okCount, errCount) for remotePeer.
func (n *Node) peerRxDecryptStats(remotePeer peer.ID) (uint64, uint64) {
	var ok, err uint64
	if v, ok2 := n.peerRxDecryptOK.Load(remotePeer); ok2 {
		ok = v.(*atomic.Uint64).Load()
	}
	if v, ok2 := n.peerRxDecryptErrs.Load(remotePeer); ok2 {
		err = v.(*atomic.Uint64).Load()
	}
	return ok, err
}

// peerRxDecryptRecentErrsStats returns the reset-on-success recent failure
// count for remotePeer. A successful decrypt zeroes it, so it only reflects
// *current* decryption trouble — used by the UI to avoid sticking a stale
// single handshake-window failure onto the connection state.
func (n *Node) peerRxDecryptRecentErrsStats(remotePeer peer.ID) uint64 {
	if v, ok2 := n.peerRxDecryptRecentErrs.Load(remotePeer); ok2 {
		return v.(*atomic.Uint64).Load()
	}
	return 0
}

// peerSeqSyncConvergeMs returns the measured handshake convergence latency (ms)
// for remotePeer, or 0 if not yet measured / unknown.
func (n *Node) peerSeqSyncConvergeMs(remotePeer peer.ID) uint64 {
	if v, ok2 := n.seqsyncConvergeMs.Load(remotePeer); ok2 {
		return v.(*atomic.Uint64).Load()
	}
	return 0
}

// recordPeerTxBytes atomically adds n TAP-payload bytes to the send counter for
// targetPeer. Overlay padding, encryption overhead, relay envelopes, and
// control-plane traffic must not be included: the WebUI presents this value as
// application-facing TAP throughput.
func (n *Node) recordPeerTxBytes(targetPeer peer.ID, nBytes int) {
	if nBytes <= 0 {
		return
	}
	if v, ok := n.peerTxBytes.Load(targetPeer); ok {
		v.(*atomic.Uint64).Add(uint64(nBytes))
		return
	}
	v, _ := n.peerTxBytes.LoadOrStore(targetPeer, new(atomic.Uint64))
	v.(*atomic.Uint64).Add(uint64(nBytes))
}

// recordPeerRxBytes atomically adds n accepted TAP-payload bytes to the receive
// counter for sourcePeer. Keep it symmetric with recordPeerTxBytes so a padded
// TCP ACK is displayed at its real Ethernet size instead of the padded wire size.
func (n *Node) recordPeerRxBytes(sourcePeer peer.ID, nBytes int) {
	if nBytes <= 0 {
		return
	}
	if v, ok := n.peerRxBytes.Load(sourcePeer); ok {
		v.(*atomic.Uint64).Add(uint64(nBytes))
		return
	}
	v, _ := n.peerRxBytes.LoadOrStore(sourcePeer, new(atomic.Uint64))
	v.(*atomic.Uint64).Add(uint64(nBytes))
}

// tapPayloadLenFromPackedFrame returns the original Ethernet-frame length from
// a plaintext p2ptap frame. Send paths call this before per-peer encryption and
// fragmentation so the topology rate is independent of obfuscation settings.
// Invalid/non-p2ptap data contributes nothing to TAP throughput.
func tapPayloadLenFromPackedFrame(packed []byte) int {
	// Reads the PayloadLen field straight out of the immutable header instead of
	// unpacking the whole frame just to ask for its payload length. Pack writes
	// this at [11:13], and UnpackWith's only checks the nil-cipher path performs
	// are the length bound, the magic and HeaderLen+pLen <= len(frame) — so this
	// mirrors them and returns the same value for every input.
	if len(packed) < obfuscate.HeaderLen {
		return 0
	}
	if binary.BigEndian.Uint16(packed[0:2]) != obfuscate.FrameMagic {
		return 0
	}
	pLen := int(binary.BigEndian.Uint16(packed[11:13]))
	if obfuscate.HeaderLen+pLen > len(packed) {
		return 0
	}
	return pLen
}

// tapPayloadStat is the TAP-payload accounting for one logical p2ptap frame
// (or coalesced batch) as it is about to be written. bytes is the sum of the
// Ethernet-frame payloads actually carried (batch header excluded) and frames
// is the number of those payloads. Both are what the receiver attributes per
// path on the RX side, so a per-path TX/RX comparison is apples-to-apples.
type tapPayloadStat struct {
	bytes  int
	frames int
}

// framePayloadStats derives the TAP-payload accounting from a packed p2ptap
// frame. A coalesced batch payload (BuildBatchPayload) counts each sub-frame
// separately and excludes the batch envelope header, so its totals match the
// per-sub-frame RX attribution exactly; a plain frame counts as one payload of
// its own length.
func framePayloadStats(packed []byte) tapPayloadStat {
	pLen := tapPayloadLenFromPackedFrame(packed)
	if pLen <= 0 || obfuscate.HeaderLen+pLen > len(packed) {
		return tapPayloadStat{}
	}
	payload := packed[obfuscate.HeaderLen : obfuscate.HeaderLen+pLen]
	if subs, ok := obfuscate.SplitBatchPayload(payload); ok {
		total := 0
		for _, s := range subs {
			total += len(s)
		}
		return tapPayloadStat{bytes: total, frames: len(subs)}
	}
	return tapPayloadStat{bytes: pLen, frames: 1}
}

// getPeerSpeed returns the locally-computed tx/rx speed (bytes/sec) for a peer.
func (n *Node) getPeerSpeed(pID peer.ID) (txSpd, rxSpd uint64) {
	n.perPeerBytesMu.RLock()
	defer n.perPeerBytesMu.RUnlock()
	txSpd = n.perPeerTxSpeed[pID]
	rxSpd = n.perPeerRxSpeed[pID]
	return
}

// dispatchTask represents a single P2P frame send job picked up by a dispatch worker.
type dispatchTask struct {
	kind      uint8            // 0=unicast, 1=broadcast, 2=relay
	target    peer.ID          // unicast/relay destination
	relayHop  peer.ID          // relay next-hop (only for kind=2)
	dstMAC    net.HardwareAddr // L2 destination (unicast circuit-breaker key)
	data      []byte
	relayData []byte // relay-wrapped data (only for kind=2)
	origLen   int    // original Ethernet frame length (TX bytes to count on success)
	urgent    bool   // when true, queued on urgentDispatchCh (front of send queue)
	// owned marks data as pooled (acquireFrameBuf). When true the consumer must
	// release it with releaseFrameBuf after transmitting; urgent frames from
	// callers and relay fallbacks are NOT pooled and stay false.
	owned bool
	// relayRelease releases the pooled relayData buffer exactly once. Called by
	// the relay pool's onSent OR onFail callback (exactly one fires per job), or
	// by the dispatch drop path when the task never reaches a worker. Nil when
	// relayData is a heap allocation (historical behavior).
	relayRelease func()
}

// bcastDedupRing is a lightweight content-based deduplication ring for
// broadcast/multicast frames that arrive from multiple peers. Without this,
// the same L2 frame written to TAP N times (once per peer stream) wastes
// kernel CPU and can confuse upper-layer protocols. Uses a hash map with lazy
// expiry eviction instead of a linear ring so lookups are O(1).
const (
	// bcastDedupTTL is how long a broadcast frame's hash suppresses an identical
	// duplicate from a DIFFERENT peer. It must exceed the worst case for the same
	// frame to arrive over several peer streams (a few hundred ms of fan-out
	// skew), but stay short enough that legitimately recurring frames (ARP, mDNS,
	// IPv6 Router Solicitation, MLD Report) are not suppressed for long.
	bcastDedupTTL = 2 * time.Second
	// bcastDedupMaxEntries caps the ring so a unique-content broadcast flood
	// cannot grow it without bound.
	bcastDedupMaxEntries = 1024
)

// bcastDedupEntry records when a content hash was first seen and by whom, so a
// retransmit from the same source can be told apart from the same frame
// arriving over a different path.
type bcastDedupEntry struct {
	at   time.Time
	peer peer.ID
}

// bcastDedupShards splits the broadcast dedup ring: one global mutex made every
// stream-reader goroutine's broadcast frame serialise behind the same lock, and
// the at-capacity eviction scan walked up to bcastDedupMaxEntries entries per
// insert. Sharding by hash divides both by the shard count while keeping the
// SAME total entry budget and identical per-hash semantics.
const bcastDedupShards = 8

type bcastDedupShard struct {
	mu      sync.Mutex
	entries map[uint64]bcastDedupEntry
}

type bcastDedupRing struct {
	shards [bcastDedupShards]bcastDedupShard
}

// isDuplicate reports whether content hash h should be suppressed for a frame
// from `from`. A fresh entry from a DIFFERENT peer is the redundant copy we
// want to drop. A fresh entry from the SAME peer is a retransmit and must be
// delivered: its first copy reached us but the sender never saw the reply —
// which is precisely the case a retransmit exists for. Keying the ring on the
// hash alone collapsed those two situations, so an ARP / Router Solicitation /
// MLD Report that Linux retries roughly every second was held back for the
// whole TTL even though suppressing it could only make the operation fail
// slower.
func (r *bcastDedupRing) isDuplicate(from peer.ID, h uint64) bool {
	if h == 0 {
		return false
	}
	s := &r.shards[h&(bcastDedupShards-1)]
	shardCap := bcastDedupMaxEntries / bcastDedupShards
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries == nil {
		s.entries = make(map[uint64]bcastDedupEntry, shardCap/2)
	}
	if e, ok := s.entries[h]; ok && now.Sub(e.at) < bcastDedupTTL {
		if e.peer == from {
			// Same source retransmitting. Refresh so its next attempt is not
			// rejected as a duplicate of itself either.
			s.entries[h] = bcastDedupEntry{at: now, peer: from}
			return false
		}
		return true
	}
	// Evict on EVERY insert at capacity, not only when the map first overflows.
	// A sustained flood of unique-content broadcasts (DHCPDISCOVERs with distinct
	// client IDs, mDNS) pins the shard at shardCap where nothing has expired
	// yet, so every new hash is a miss and the ring silently stops filtering at
	// exactly the moment it is most needed.
	if len(s.entries) >= shardCap {
		for k, e := range s.entries {
			if now.Sub(e.at) >= bcastDedupTTL {
				delete(s.entries, k)
			}
		}
		if len(s.entries) >= shardCap {
			// Nothing is expirable, so the traffic is genuinely unique-content and
			// no ring could deduplicate it anyway. Drop the oldest half to keep
			// accepting new hashes instead of holding a frozen set forever.
			evict := len(s.entries) - shardCap/2
			for k := range s.entries {
				if evict <= 0 {
					break
				}
				delete(s.entries, k)
				evict--
			}
		}
	}
	s.entries[h] = bcastDedupEntry{at: now, peer: from}
	return false
}

// fnvHash64 returns a FNV-1a 64-bit hash of data (fast, good distribution).
// Inlined: hash/fnv.New64a() boxes the hasher behind an interface and allocates
// on EVERY broadcast frame; the arithmetic here is identical to the stdlib
// FNV-1a-64 and allocates nothing.
func fnvHash64(data []byte) uint64 {
	const (
		fnvOffset64 uint64 = 14695981039346656037
		fnvPrime64  uint64 = 1099511628211
	)
	h := fnvOffset64
	for _, b := range data {
		h ^= uint64(b)
		h *= fnvPrime64
	}
	return h
}

// isBroadcastOrMulticastMAC returns true if mac is a group address
// (broadcast FF:FF:FF:FF:FF:FF, or multicast with bit 0 of first byte set).
func isBroadcastOrMulticastMAC(mac net.HardwareAddr) bool {
	if len(mac) < 1 {
		return false
	}
	return mac[0]&1 == 1
}

type mdnsNotifee struct {
	h    host.Host
	node atomic.Pointer[Node]
}

func (m *mdnsNotifee) HandlePeerFound(pi peer.AddrInfo) {
	if pi.ID == m.h.ID() {
		return
	}
	// mDNS fires repeatedly for peers already connected (and on every network
	// change); skip redialing an established session to avoid connection churn.
	if m.h.Network().Connectedness(pi.ID) != network.NotConnected {
		return
	}
	log.Info("mDNS discovered local LAN peer %s, connecting...", pi.ID.String())
	go func(info peer.AddrInfo) {
		if n := m.node.Load(); n != nil {
			// dialDiscoveredWithRetry (dialInParallel underneath, for relay
			// fallback / backoff / coalescing): one failed attempt used to leave
			// a LAN peer undisconnected-but-unreachable until the next trigger.
			n.dialDiscoveredWithRetry(info, "mdns")
			return
		}
		// Fallback: raw Host.Connect if node not yet initialized (startup race).
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := m.h.Connect(ctx, info); err != nil {
			log.Debug("mDNS connect to peer %s failed: %v", info.ID.String(), err)
		} else {
			log.Info("mDNS connected to peer %s successfully", info.ID.String())
		}
	}(pi)
}

// NewNode builds a Node using the supplied observer.Collector as the WebUI
// telemetry sink. The collector must be created by the caller (e.g. the web
// package's StatsCollector) so that the domain core never imports the web
// package.
func NewNode(cfg *config.Config, collector observer.Collector) (*Node, error) {
	return NewNodeWithTAP(cfg, nil, collector)
}

// physicalNICIPs returns the global (non-loopback, non-link-local, non-overlay,
// non-virtual) IP addresses of all up physical interfaces. These are the
// addresses the node should actually listen on for multi-NIC inbound.
func physicalNICIPs() ([]net.IP, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 {
			continue
		}
		if isVirtualInterface(ifc.Name) {
			continue
		}
		addrs, err := ifc.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}
			if isOverlayIPAddress(ip.String()) {
				continue
			}
			out = append(out, ip)
		}
	}
	return out, nil
}

// replaceIPInMultiaddr returns a copy of addr with its ip4/ip6 component
// replaced by newIP, using the component-level API (not string splitting).
func replaceIPInMultiaddr(addr multiaddr.Multiaddr, newIP string) (multiaddr.Multiaddr, error) {
	return ReplaceIPInMultiaddr(addr, newIP)
}

// expandListenAddr expands a listen multiaddr whose IP component is the
// wildcard (0.0.0.0 / ::) into one multiaddr per eligible physical NIC IP,
// preserving the transport/port. Concrete-IP or non-IP addrs are returned
// unchanged. If no eligible NIC IP exists the original addr is returned as a
// fallback (it then binds via the cached default egress interface). This gives
// libp2p true multi-NIC inbound: each listener ends up on its own NIC, and the
// per-NIC socket hook pins its reply path off the TAP.
func expandListenAddr(addr multiaddr.Multiaddr) []multiaddr.Multiaddr {
	if runtime.GOOS == "android" {
		return []multiaddr.Multiaddr{addr}
	}
	var family string
	if ip4, err := addr.ValueForProtocol(multiaddr.P_IP4); err == nil {
		family = "ip4"
		if ip4 != "0.0.0.0" {
			return []multiaddr.Multiaddr{addr}
		}
	} else if ip6, err := addr.ValueForProtocol(multiaddr.P_IP6); err == nil {
		family = "ip6"
		if ip6 != "::" {
			return []multiaddr.Multiaddr{addr}
		}
	} else {
		return []multiaddr.Multiaddr{addr}
	}

	ips, err := physicalNICIPs()
	if err != nil || len(ips) == 0 {
		return []multiaddr.Multiaddr{addr}
	}
	var expanded []multiaddr.Multiaddr
	for _, ip := range ips {
		if family == "ip4" && ip.To4() == nil {
			continue
		}
		if family == "ip6" && ip.To4() != nil {
			continue
		}
		newAddr, e := replaceIPInMultiaddr(addr, ip.String())
		if e != nil {
			log.Warn("failed to expand listen addr %s with %s: %v", addr, ip, e)
			continue
		}
		expanded = append(expanded, newAddr)
	}
	if len(expanded) == 0 {
		// No physical NIC found: do NOT fall back to the wildcard address.
		// libp2p resolves wildcards against ALL interfaces, including the
		// TAP device, which would advertise fd00::/8 overlay addresses.
		return nil
	}
	return expanded
}

func NewNodeWithTAP(cfg *config.Config, overrideTAP tap.TAPDevice, collector observer.Collector) (*Node, error) {
	ctx, cancel := context.WithCancel(context.Background())

	if collector == nil {
		collector = noopCollector{}
	}

	var tapDev tap.TAPDevice
	var ownedTAP bool // true when WE created tapDev and are responsible for closing it on a construction error
	var err error
	if overrideTAP != nil {
		tapDev = overrideTAP
	} else {
		tapDev, err = tap.CreateTAPDevice(cfg.TapName, cfg.TapIP, cfg.TapIPv6, cfg.TapMAC, cfg.DriverType, cfg.MTU)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("failed to create TAP device: %w", err)
		}
		ownedTAP = true
	}

	// On Linux, MAC() is backed by a fresh netlink read.  Treat that as a
	// startup invariant: rewriteRxDstMAC must never inject frames addressed to a
	// configured-but-not-actually-owned MAC, or the kernel can drop them at L2.
	// Other backends do not necessarily expose a kernel readback, so retain their
	// existing best-effort auto-detection behavior.
	if err := verifyTAPMAC(cfg, tapDev); err != nil {
		cancel()
		if ownedTAP {
			_ = tapDev.Close()
		}
		return nil, err
	}

	// Register the TAP interface so socket protection never binds P2P sockets
	// onto the local tunnel device (which would route egress into the tunnel
	// and cause "unreachable network" dial errors on the physical network).
	RegisterProtectedExcludeInterface(cfg.TapName)

	// Probe and cache the system default egress interface NOW — before any Exit
	// Node default route hijacks the TAP device. Once the TAP becomes the
	// default gateway, "which interface is the default" can no longer be derived
	// from the routing table, so we must remember the real physical NIC up front
	// and bind every P2P socket to it for the lifetime of the process.
	DetectDefaultEgressInterface()

	// Pre-parse bootstrap peers into AddrInfo for relay and connection
	var bootstrapRelays []peer.AddrInfo
	for _, bStr := range cfg.BootstrapPeers {
		ma, err := multiaddr.NewMultiaddr(bStr)
		if err != nil {
			log.Debug("Invalid bootstrap multiaddr '%s': %v", bStr, err)
			continue
		}
		info, err := peer.AddrInfoFromP2pAddr(ma)
		if err != nil {
			log.Debug("Cannot parse AddrInfo from bootstrap '%s': %v", bStr, err)
			continue
		}
		bootstrapRelays = append(bootstrapRelays, *info)
	}
	log.Debug("Parsed %d bootstrap peers as relay candidates", len(bootstrapRelays))

	yamuxOpt := *yamux.DefaultTransport
	yamuxOpt.MaxStreamWindowSize = 16 * 1024 * 1024 // 16 MB stream window for Gigabit+ throughput
	// Keep yamux's own keepalive ENABLED. go-yamux runs its RTT-measurement
	// pings unconditionally (startMeasureRTT, every MeasureRTTInterval), so this
	// flag adds no extra frames on the wire. What it actually controls is only
	// whether a *failed* ping closes the session. Left disabled, a half-dead
	// TCP connection is never detected by the muxer: the measurement ping just
	// times out and the error is discarded. p2ptap's own peerPingPongLoop does
	// cover mesh peers, but it deliberately skips bootstrap peers — so without
	// muxer-level keepalive a silently broken link to a bootstrap node (the one
	// carrying the relay and the SeqSync control plane) stays half-open
	// indefinitely and every stream on it hangs. Enabling it costs nothing and
	// makes that link fail fast instead.
	yamuxOpt.EnableKeepAlive = true
	yamuxOpt.KeepAliveInterval = 30 * time.Second
	// ConnectionWriteTimeout is the per-write safety valve: a write that stalls
	// this long fails the whole session, muxed streams included. 5s (vs the 10s
	// default) makes a genuinely wedged connection visible quickly. It applies
	// to ordinary data writes as well as to keepalive pings, so it sets the
	// burst tolerance of every multiplexed connection, not just keepalive.
	yamuxOpt.ConnectionWriteTimeout = 5 * time.Second

	setOverlayCIDRs(cfg.TapIP, cfg.TapIPv6)

	log.Info("Transport config: TCP=%v QUIC=%v WebRTC=%v WebTransport=%v circuit-relay=%v hole-punching=%v",
		cfg.Transports.EnableTCPReuse, cfg.Transports.EnableQUICReuse,
		cfg.Transports.EnableWebRTC, cfg.Transports.EnableWebTransport,
		cfg.Transports.CircuitRelayEnabled(), cfg.Transports.HolePunchingEnabled())

	// The AddrsFactory closure is the one place that sees every listener address
	// libp2p reports BEFORE filterAdvertisedAddrs drops loopback and TAP addrs.
	// Host.Addrs() is therefore the *advertised* set, not the *bound* set, which
	// makes it the wrong signal for "did the transports bind at all": a node
	// listening only on 127.0.0.1 advertises zero addresses while its listener
	// works perfectly. Capture the pre-filter set here so the post-creation check
	// can tell "bound nothing" (fail) apart from "bound only loopback" (valid
	// locally, unreachable from any other machine — warn instead).
	var (
		boundMu    sync.Mutex
		boundAddrs []multiaddr.Multiaddr
		boundSeen  = map[string]bool{}
	)

	// Shared configuration slot, published before libp2p.New runs. Transport
	// factories below are built inside libp2p.New — before this Node exists —
	// so they cannot reach n.config(); they read this same slot instead, which
	// is why the WebRTC ICE server list can be hot-reloaded.
	cfgSnapshot := new(atomic.Pointer[config.Config])
	cfgSnapshot.Store(cfg)
	turnState := newNodeTURNState()
	stunState := newNodeSTUNState()
	// Seed the advertised-subnet cache alongside the config snapshot it is
	// derived from, so the first data-plane frame takes the cached path.
	advertisedNetsSlot := new(atomic.Pointer[advertisedNetsCache])
	advertisedNetsSlot.Store(&advertisedNetsCache{cfg: cfg, nets: parseAdvertisedSubnets(cfg.AdvertisedSubnets)})

	opts := []libp2p.Option{
		libp2p.Muxer("/yamux/1.0.0", &yamuxOpt),
		// NoDelayDialRanker: our dialInParallel already does its own
		// prioritization and race. The default DialRanker re-sorts addresses
		// (WebRTC last, 1s delay) and adds 250ms stagger between QUIC addrs,
		// undoing all of our scoring. NoDelay preserves our order and dials
		// all addrs simultaneously.
		libp2p.SwarmOpts(swarm.WithDialRanker(swarm.NoDelayDialRanker)),
		// The stock black hole counters (N=100, MinSuccesses=5) are tuned for
		// the staggered dial ranker, where one peer round yields a few results.
		// NoDelayDialRanker fires every address at delay 0, so one round yields
		// six and a fleet with a handful of relay-only peers (symmetric NAT,
		// no TURN) sinks the success ratio below 5% node-wide. The detector
		// then strips every public UDP address for every peer, and the node
		// silently degrades to relay+TCP for 99 of every 100 dial attempts
		// with nothing in the logs.
		//
		// Disabling the UDP filter is the right call for a P2P VPN that always
		// has a relay fallback, and it is backwards here: hole punching and
		// DCUtR are the only way to reach a symmetric-NAT peer at all, so
		// blocking public UDP is what makes them unreachable. Per-peer backoff
		// in dial_worker already stops us hammering a peer we know is dead.
		libp2p.SwarmOpts(swarm.WithUDPBlackHoleSuccessCounter(
			&swarm.BlackHoleSuccessCounter{N: 100, MinSuccesses: 0, Name: "UDP"})),
		// The IPv6 filter stays armed: a host on an IPv4-only network really
		// does burn a dial on every IPv6 address, and dial_worker no longer
		// counts the cancelled IPv6 leg as a network failure.
		libp2p.SwarmOpts(swarm.WithIPv6BlackHoleSuccessCounter(
			&swarm.BlackHoleSuccessCounter{N: 100, MinSuccesses: 5, Name: "IPv6"})),
		libp2p.NATPortMap(),
		libp2p.EnableNATService(),
		libp2p.AddrsFactory(func(addrs []multiaddr.Multiaddr) []multiaddr.Multiaddr {
			// Record every address libp2p has ever reported as a listener, before
			// the loopback/TAP filter below removes them. Called from several
			// goroutines (initial host setup plus later addr updates).
			boundMu.Lock()
			for _, a := range addrs {
				if boundSeen[a.String()] {
					continue
				}
				boundSeen[a.String()] = true
				boundAddrs = append(boundAddrs, a)
			}
			boundMu.Unlock()

			filtered := filterAdvertisedAddrs(addrs, cfg.TapIP, cfg.TapIPv6, cfg.WebUI.ListenIP, cfg.WebUI.ListenIPv6)
			// rebind each STUN-observed public IP onto our own listener ports —
			// the port STUN reports belongs to a closed probe socket.
			var stunAddrs []multiaddr.Multiaddr
			if stunState.canAdvertiseReflexiveUDP() {
				stunAddrs = reflexiveUDPAddrs(stunState.getUDPAddrs(), addrs)
			}
			if len(stunAddrs) > 0 {
				log.Debug("AddrFactory: injecting %d STUN server-reflexive addr(s): %v", len(stunAddrs), stunAddrs)
				filtered = append(filtered, stunAddrs...)
			}
			tcpStunAddrs := stunState.getTCPAddrs()
			if len(tcpStunAddrs) > 0 {
				log.Debug("AddrFactory: injecting %d TCP STUN server-reflexive addr(s): %v", len(tcpStunAddrs), tcpStunAddrs)
				filtered = append(filtered, tcpStunAddrs...)
			}
			turnAddrs := turnState.getRelayAddrs()
			if len(turnAddrs) > 0 {
				log.Debug("AddrFactory: injecting %d TURN relay addr(s): %v", len(turnAddrs), turnAddrs)
				filtered = append(filtered, turnAddrs...)
			}
			return filtered
		}),
		libp2p.ConnectionGater(&overlayConnGater{}),
	}

	// ConnManager: without one, libp2p installs its built-in default, which
	// trims the lowest-value peer's connections every 10 s once the watermark
	// is exceeded. That is the wrong policy for a p2ptap mesh — see
	// buildConnManager for why the bootstrap links are the ones that suffer.
	connMgr, protectedPeers, err := buildConnManager(bootstrapRelays, cfg.StaticPeers)
	if err != nil {
		cancel()
		if ownedTAP {
			_ = tapDev.Close()
		}
		return nil, fmt.Errorf("build connection manager: %w", err)
	}
	log.Info("ConnManager %d/%d connections, %d peer(s) protected from trimming (bootstrap + static)",
		connMgrLowWater, connMgrHighWater, protectedPeers)
	opts = append(opts, libp2p.ConnectionManager(connMgr))

	// Reachability: by default let AutoNAT auto-detect. A node with a public IP
	// then advertises its direct addresses so peers can dial it DIRECTLY instead
	// of always going through a relay (direct-first). Forcing private on every
	// node suppressed public address advertisement entirely and pinned
	// public-IP peers to relay. ForcePrivateReachability is the opt-in escape
	// hatch for networks where AutoNAT is unreliable; it restores the old
	// always-advertise-relay behavior (DCUtR hole punching still applies).
	if cfg.ForcePrivateReachability {
		log.Info("ForcePrivateReachability=true: host always advertises relay addresses (AutoNAT deemed unreliable)")
		opts = append(opts, libp2p.ForceReachabilityPrivate())
	}

	// Circuit relay and DCUtR hole-punching, gated independently. disable_relay
	// is the legacy umbrella that still turns both off; disable_circuit_relay and
	// disable_hole_punching split them, so a one-sided diagnosis is possible
	// (disable circuit relay to confirm a peer was auto-relayed, or disable
	// hole-punching to confirm connections came from punches). p2ptap's own
	// overlay relay (OverlayRelayProtocolID) is never gated here.
	if off := cfg.Transports.DisabledRelayFeatures(); len(off) > 0 {
		log.Warn("Relay features OFF: %s. That only disables libp2p circuit relay — p2ptap's own overlay relay and boot relay stay active, so a peer reachable through either is unaffected; only a peer reachable exclusively via a static relay is lost.",
			strings.Join(off, " and "))
	}
	if cfg.Transports.CircuitRelayEnabled() {
		opts = append(opts, libp2p.EnableRelay())
		if cfg.Transports.HolePunchingEnabled() {
			opts = append(opts, libp2p.EnableHolePunching(
				holepunch.DirectDialTimeout(cfg.HolePunchTimeout),
			))
		}
		// Enable AutoRelay with bootstrap peers as static relay servers.
		//
		// The size of the static list must NOT drive how eager AutoRelay is.
		// WithStaticRelays sets minCandidates AND desiredRelays to the number of
		// relays, so with the nine default bootstrap peers the finder would wait
		// for nine connected candidates before taking its first reservation, then
		// hold a three-minute boot delay on top of that, then strive to keep nine
		// simultaneous reservations alive. A peer behind symmetric NAT has nothing
		// but relay, so while the finder waits it is simply invisible. Two
		// reservations is enough redundancy; libp2p ships that as the default
		// precisely because more buys nothing but resource use. The overrides are
		// passed into EnableAutoRelayWithStaticRelays, which PREPENDS
		// WithStaticRelays, so everything here wins.
		if len(bootstrapRelays) > 0 {
			wantRelays := len(bootstrapRelays)
			if wantRelays > 2 {
				wantRelays = 2
			}
			opts = append(opts, libp2p.EnableAutoRelayWithStaticRelays(bootstrapRelays,
				autorelay.WithBootDelay(0),
				autorelay.WithMinCandidates(1),
				autorelay.WithMaxCandidates(len(bootstrapRelays)),
				autorelay.WithNumRelays(wantRelays),
				// Backoff applies only AFTER the first reserve failure (see
				// relay_finder.go connectToRelay): a first failure is usually the
				// startup race where the boot's PSK ACL denies RESERVE while
				// ensureRelayAuth is still in flight. 1m keeps a genuinely failing
				// relay out of the rotation without making the node invisible to
				// inbound circuit dials for the old 5m on every boot.
				autorelay.WithBackoff(1*time.Minute),
			))
			log.Info("AutoRelay enabled with %d static relay servers (targeting %d reservation(s), no boot delay)", len(bootstrapRelays), wantRelays)
		} else {
			log.Warn("No bootstrap peers configured — NAT traversal via relay will be unavailable")
		}
	}

	// Persistent Node Identity Key
	if cfg.NodeKeyFile != "" {
		log.Debug("Loading persistent identity key from: %s", cfg.NodeKeyFile)
		privKey, err := loadOrGenerateNodeKey(cfg.NodeKeyFile)
		if err != nil {
			// Fatal, deliberately. The old behaviour logged a warning and let
			// libp2p mint an ephemeral identity, which meant the node came up
			// under a different Peer ID every time the key was unreadable or the
			// path was not writable — its mesh peers kept dialling an address
			// that belonged to nobody, and nothing in the app said so. An
			// explicit misconfiguration is much cheaper to diagnose than a mesh
			// membership that silently changes on every restart.
			cancel()
			if ownedTAP {
				_ = tapDev.Close()
			}
			return nil, fmt.Errorf("node identity key %s is unusable: %w (fix the path/permissions, or set node_key_file to \"\" to run with an ephemeral identity on purpose)", cfg.NodeKeyFile, err)
		}
		opts = append(opts, libp2p.Identity(privKey))
		log.Debug("Persistent identity key loaded successfully")
	}

	// Parse listen addrs according to enabled transport flags.
	// transportFromStr uses protocol codes, not string matching, so
	// WebTransport (/udp/N/quic-v1/webtransport) is correctly identified
	// as "webtransport" rather than "quic".
	var addrs []multiaddr.Multiaddr
	skippedAddrs := 0
	for _, aStr := range cfg.ListenAddrs {
		switch transportFromStr(aStr) {
		case "webtransport":
			if !cfg.Transports.EnableWebTransport {
				log.Debug("Skipping disabled WebTransport listen addr: %s", aStr)
				skippedAddrs++
				continue
			}
		case "quic":
			if !cfg.Transports.EnableQUICReuse {
				log.Debug("Skipping disabled QUIC listen addr: %s", aStr)
				skippedAddrs++
				continue
			}
		case "webrtc":
			if !cfg.Transports.EnableWebRTC {
				log.Debug("Skipping disabled WebRTC listen addr: %s", aStr)
				skippedAddrs++
				continue
			}
		case "tcp":
			if !cfg.Transports.EnableTCPReuse {
				log.Debug("Skipping disabled TCP listen addr: %s", aStr)
				skippedAddrs++
				continue
			}
		}
		if err := ValidateListenAddr(aStr); err != nil {
			log.Warn("Skipping invalid listen address '%s': %v", aStr, err)
			skippedAddrs++
			continue
		}
		ma, _ := multiaddr.NewMultiaddr(aStr)
		addrs = append(addrs, expandListenAddr(ma)...)
	}

	// When no user-configured addresses survive (or none were configured at
	// all), generate default wildcard listen addresses for ENABLED transports
	// only.  Without this, libp2p falls back to its built-in defaults which
	// include ALL protocols — so a disabled transport still gets listeners and
	// Host.Addrs() reports addresses the user did not ask for.
	if len(addrs) == 0 {
		log.Debug("No user-configured listen addrs — generating defaults for enabled transports only")
		for _, e := range []struct {
			enabled bool
			addrs   []string
		}{
			{cfg.Transports.EnableTCPReuse, []string{"/ip4/0.0.0.0/tcp/0", "/ip6/::/tcp/0"}},
			{cfg.Transports.EnableQUICReuse, []string{"/ip4/0.0.0.0/udp/0/quic-v1", "/ip6/::/udp/0/quic-v1"}},
			{cfg.Transports.EnableWebRTC, []string{"/ip4/0.0.0.0/udp/0/webrtc-direct", "/ip6/::/udp/0/webrtc-direct"}},
			{cfg.Transports.EnableWebTransport, []string{"/ip4/0.0.0.0/udp/0/quic-v1/webtransport", "/ip6/::/udp/0/quic-v1/webtransport"}},
		} {
			if !e.enabled {
				continue
			}
			for _, aStr := range e.addrs {
				if ma, err := multiaddr.NewMultiaddr(aStr); err == nil {
					addrs = append(addrs, expandListenAddr(ma)...)
				}
			}
		}
	}

	if len(addrs) > 0 {
		opts = append(opts, libp2p.ListenAddrs(addrs...))
		log.Info("Configured %d listen addresses (physical-NIC expanded, %d skipped by transport gates)",
			len(addrs), skippedAddrs)
	} else {
		log.Warn("No listen addresses configured after transport filtering (all %d addr(s) skipped) — node will have no listeners", skippedAddrs)
	}

	// Use NullResourceManager to prevent stream limits from dropping high-rate TAP forwarding frames
	opts = append(opts, libp2p.ResourceManager(&network.NullResourceManager{}))

	// Socket protection: bind every P2P TCP socket (dialed by this process) to
	// the physical interface so that when the TAP adapter becomes the default
	// gateway (exit node mode) the P2P control plane never loops back into the
	// tunnel. This is the program-level "exclude all sockets from this process"
	// mechanism that complements the per-endpoint host routes.
	opts = append(opts, libp2p.Transport(tcpt.NewTCPTransport,
		tcpt.WithDialerForAddr(func(raddr multiaddr.Multiaddr) (tcpt.ContextDialer, error) {
			return &net.Dialer{
				Timeout:   30 * time.Second,
				KeepAlive: 15 * time.Second,
				Control:   GetSocketControlHookForOverlay("", cfg.TapIP, cfg.TapIPv6),
			}, nil
		}),
		tcpt.WithListenControl(listenerProtectControl),
	))
	log.Info("TCP transport registered (socket-protected)")
	if !cfg.Transports.EnableTCPReuse {
		log.Info("TCP listening DISABLED — no /tcp/ listeners, but the transport still dials /tcp/ addresses learned from peers")
	}

	// TLS ClientHello SNI: one setting covers BOTH security paths — TLS-over-TCP
	// (DefaultSecurity negotiates /tls/1.0.0 first) and QUIC — because both build
	// their client tls.Config from the shared p2ptls Identity.ConfigForPeer. Empty
	// (default) sends no server_name, matching upstream. Cosmetic only: peer identity
	// is verified from the signed cert extension, never the SNI.
	//
	// Two modes: static tls_server_name, or per-peer tls_sni_suffix (SNI =
	// "<label(peerID)>.<suffix>", distinct+stable per link). Suffix wins if set.
	p2ptls.SetDialServerName(cfg.Transports.TLSServerName)
	p2ptls.SetDialSNISuffix(cfg.Transports.TLSSNISuffix)

	// Socket protection for QUIC (UDP): libp2p's QUIC transport routes every UDP
	// socket — both listening and dialing — through a single ConnManager factory
	// (quicreuse). By overriding that factory with OverrideListenUDP we bind all
	// QUIC sockets to the physical interface, again preventing them from looping
	// back into the TAP tunnel when it becomes the default gateway. This is the
	// same program-level exclusion as the TCP path above but applied to UDP.
	//
	// QUIC and WebTransport are BOTH quicreuse users and must share ONE
	// ConnManager, which is how upstream lets /udp/N/quic-v1 and
	// /udp/N/quic-v1/webtransport bind the same socket and demultiplex incoming
	// connections by ALPN. Registering the manager through QUICReuse (instead of
	// building it inside the transport constructors, as the old code did) hands
	// one instance to both and keeps libp2p's ConnContext / VerifySourceAddress
	// wiring intact — see QUICReuseOption for the full failure mode each of those
	// defects produced.
	//
	// Registered unconditionally, not gated on the enable flags. This fork has no
	// DisableTransport, so a "disabled" transport is only stripped of its
	// listeners — it is still constructed from defaults.go and can still DIAL.
	// Gating the manager on the flags meant a config that disabled both QUIC and
	// WebTransport silently fell back to libp2p's stock ConnManager, whose
	// sockets are NOT bound to the physical interface. In Exit Node mode, where
	// the TAP is the default gateway, those dials would loop back into the
	// tunnel. Always wiring the protected manager keeps every QUIC and
	// WebTransport socket — listening or dialing, enabled or not — on the
	// physical interface.
	opts = append(opts, QUICReuseOption(func(network string, laddr *net.UDPAddr) (net.PacketConn, error) {
		if conn, ok := turnState.getRelayConn(laddr.String()); ok {
			log.Debug("QUIC ConnManager: using node TURN relay connection for %s", laddr.String())
			return conn, nil
		}
		return ProtectedListenUDP(network, laddr)
	}))

	opts = append(opts, libp2p.Transport(
		func(key crypto.PrivKey, cm *quicreuse.ConnManager, psk pnet.PSK, gater libp2pconnmgr.ConnectionGater, rcmgr network.ResourceManager, transportOpts ...quict.Option) (tpt.Transport, error) {
			return quict.NewTransport(key, cm, psk, gater, rcmgr, transportOpts...)
		},
	))
	log.Info("QUIC transport registered (socket-protected, shares one ConnManager with WebTransport)")
	if !cfg.Transports.EnableQUICReuse {
		log.Info("QUIC listening DISABLED — no /quic-v1/ listeners, but the transport still dials /quic-v1/ addresses learned from peers")
	}

	// Socket protection for WebRTC (UDP): the ICE agent creates its own UDP
	// sockets via a pion transport.Net. We inject a wrapper that binds every
	// listen/dial socket to the physical interface, mirroring the QUIC/TCP
	// protection so WebRTC ICE candidate traffic never loops into the TAP tunnel
	// under Exit Node. The listen socket additionally uses ProtectedListenUDP so a
	// concrete listen IP binds to its own NIC (true multi-NIC inbound). Like the
	// QUIC manager above this is unconditional, so a disabled WebRTC still dials
	// through the protected transport.Net instead of pion's unbound stock one.
	opts = append(opts, libp2p.Transport(
		func(key crypto.PrivKey, psk pnet.PSK, gater libp2pconnmgr.ConnectionGater, rcmgr network.ResourceManager, _ webrtc.ListenUDPFn, transportOpts ...webrtc.Option) (tpt.Transport, error) {
			protectedNet, err := NewProtectNetForOverlay(cfg.TapIP, cfg.TapIPv6)
			if err != nil {
				return nil, err
			}
			allOpts := append(transportOpts, webrtc.WithNet(protectedNet))
			// The STUN/TURN lists are resolved from the LIVE config snapshot for
			// every new peer connection, so a WebUI edit of the server lists
			// takes effect on the next handshake instead of needing a restart.
			// The transport cannot read n.config() here — it is built inside
			// libp2p.New, before this Node exists — so it reads cfgSnapshot,
			// the same slot the Node's config() reads through.
			allOpts = append(allOpts, webrtc.WithIceServers(
				func() []string { return loadNodeConfig(cfgSnapshot, cfg).StunServers },
				func() []string {
					urls, _, _, _ := IceTURNConfig(loadNodeConfig(cfgSnapshot, cfg).TurnServers)
					return urls
				},
				func() (string, string) {
					_, username, credential, _ := IceTURNConfig(loadNodeConfig(cfgSnapshot, cfg).TurnServers)
					return username, credential
				},
			))
			// The three closures each read the slot independently, so a reload
			// that lands between two reads could pair a new TURN list with the
			// previous credentials for one connection. Benign: IceTURNConfig
			// only accepts servers that all share one credential set, so the
			// list and its credentials always change together, and a single
			// mis-authenticated TURN attempt just falls back to the other
			// servers. A shared provider closure would hide pion's types in
			// this package to fix it, which is not worth it here.
			if len(cfg.StunServers) > 0 {
				log.Info("WebRTC configured with %d STUN server(s)", len(cfg.StunServers))
			}
			turnURLs, _, _, turnDropped := IceTURNConfig(cfg.TurnServers)
			if len(turnURLs) > 0 {
				log.Info("WebRTC configured with %d TURN server(s) with ICE credentials", len(turnURLs))
			}
			if turnDropped > 0 {
				log.Warn("%d TURN server(s) lack ?username=...&credential=... and are excluded from "+
					"WebRTC ICE: pion rejects a credential-less TURN server and aborts the whole peer "+
					"connection, which would take down every WebRTC link. The QUIC relay binder skips "+
					"them too — add credentials to use them.", turnDropped)
			}
			return webrtc.New(key, psk, gater, rcmgr, ProtectedListenUDP, allOpts...)
		},
	))
	log.Info("WebRTC transport registered (socket-protected)")
	if !cfg.Transports.EnableWebRTC {
		log.Info("WebRTC listening DISABLED — no /webrtc-direct/ listeners, but the transport still dials /webrtc-direct/ addresses learned from peers")
	}

	// WebTransport (QUIC-over-HTTP/3) reuses the same quicreuse.ConnManager as
	// the QUIC transport above — injected, never built here — so both share
	// sockets and demultiplex by ALPN instead of racing the kernel over the same
	// address.
	opts = append(opts, libp2p.Transport(
		func(key crypto.PrivKey, psk pnet.PSK, cm *quicreuse.ConnManager, gater libp2pconnmgr.ConnectionGater, rcmgr network.ResourceManager, transportOpts ...webtransport.Option) (tpt.Transport, error) {
			return webtransport.New(key, psk, cm, gater, rcmgr, transportOpts...)
		},
	))
	log.Info("WebTransport transport registered (shares the QUIC ConnManager)")
	if !cfg.Transports.EnableWebTransport {
		log.Info("WebTransport listening DISABLED — no /quic-v1/webtransport/ listeners, but the transport still dials WebTransport addresses learned from peers")
	}

	if !cfg.Transports.EnableQUICReuse && !cfg.Transports.EnableWebRTC &&
		!cfg.Transports.EnableWebTransport && !cfg.Transports.EnableTCPReuse {
		// All four listeners are gone, which makes this node dial-only: it can
		// reach peers via any address they advertise but nothing can reach it
		// directly, so every path degrades to relay / hole-punching.
		//
		// The transports themselves are still registered above (socket-protected),
		// so libp2p's FallbackDefaults cannot smuggle in an unprotected QUIC,
		// WebRTC, WebTransport or TCP. WebSocket is the one it still adds; that is
		// harmless here because no /ws/ address is ever configured.
		log.Warn("All four transport switches are OFF: no listeners, so this node is " +
			"dial-only and will rely entirely on relay or hole-punching to be reached.")
	}

	h, err := libp2p.New(opts...)
	if err != nil {
		cancel()
		// We created the TAP device ourselves but the libp2p host failed to come
		// up, so no Node was built to own (and later close) it. Release the
		// handle now — otherwise every failed-start attempt leaks an OS TAP
		// interface/handle. A caller-supplied overrideTAP is NOT ours to close.
		if ownedTAP && tapDev != nil {
			_ = tapDev.Close()
			tapDev = nil
		}
		return nil, fmt.Errorf("failed to create libp2p host: %w", err)
	}
	log.Info("libp2p host created, PeerID: %s", h.ID().String())

	// Verify the host actually bound to the configured listen addresses.
	// Without at least one listener the node cannot be dialed by peers or
	// dial any peer directly, so continuing would create a useless node that
	// can only rely on relay traversal — which requires bootstrap peers and
	// is not guaranteed. Fail fast so the caller (and tests) see a clear
	// error instead of a silent "no addresses" dial failure later.
	hostAddrs := h.Addrs()
	var listenParts []string
	for _, a := range hostAddrs {
		listenParts = append(listenParts, a.String())
	}
	// The advertised set (above) and the bound set (captured in AddrsFactory)
	// diverge whenever a listener is on loopback or a TAP address: those are
	// deliberately never advertised, so they are the only legitimate way to
	// arrive here with a live host and zero advertised addresses.
	boundMu.Lock()
	boundParts := make([]string, 0, len(boundAddrs))
	for _, a := range boundAddrs {
		boundParts = append(boundParts, a.String())
	}
	boundMu.Unlock()

	switch {
	case len(listenParts) > 0:
		log.Info("Host listening on %d address(es): %v", len(listenParts), listenParts)
	case len(boundParts) > 0:
		log.Warn("Host bound %d listener(s) %v but advertises none — every listener is loopback or TAP-only, so no other machine can dial this node. Configure a listen address on a routable interface (or a wildcard one, which expands to the physical NICs).",
			len(boundParts), boundParts)
	case !cfg.Transports.EnableTCPReuse && !cfg.Transports.EnableQUICReuse &&
		!cfg.Transports.EnableWebRTC && !cfg.Transports.EnableWebTransport:
		// Every transport switch is off, so zero listeners is what was asked
		// for, not a bind failure: this node is dial-only and is reached only
		// through relay or hole-punching. A dial-only libp2p host is perfectly
		// functional, so do not fail the node for it.
		log.Warn("Host has no listeners by design (all transport switches OFF): this " +
			"node is dial-only and can only be reached via relay or hole-punching.")
	default:
		// Clean up resources before returning the error: cancel the context
		// (stops any goroutines started so far), close the host (releases
		// bound sockets and transport resources), and release the TAP device
		// handle if we created it. Mirrors the libp2p.New error path above.
		cancel()
		_ = h.Close()
		if ownedTAP && tapDev != nil {
			_ = tapDev.Close()
			tapDev = nil
		}
		return nil, fmt.Errorf(
			"libp2p host has no listen addresses: configured %d addr(s) but host bound 0 — "+
				"check listen address config, transport flags, and platform socket permissions",
			len(addrs),
		)
	}

	// Initialize Kademlia DHT with configured bootstrap peers, but defer
	// Bootstrap() until Start has connected at least one discovery peer.
	bootstrapInfos := make([]peer.AddrInfo, 0, len(cfg.BootstrapPeers))
	for _, raw := range cfg.BootstrapPeers {
		ma, parseErr := multiaddr.NewMultiaddr(raw)
		if parseErr != nil {
			continue
		}
		info, parseErr := peer.AddrInfoFromP2pAddr(ma)
		if parseErr == nil {
			bootstrapInfos = append(bootstrapInfos, *info)
		}
	}
	var kdht *dht.IpfsDHT
	if len(bootstrapInfos) > 0 {
		kdht, err = dht.New(h, dht.BootstrapPeers(bootstrapInfos...))
	} else {
		kdht, err = dht.New(h)
	}
	if err != nil {
		log.Warn("DHT init error: %v", err)
	}

	// Initialize mDNS LAN Auto-Discovery if enabled
	var mdnsN *mdnsNotifee
	if cfg.EnableMDNS {
		mdnsN = &mdnsNotifee{h: h}
		s := mdns.NewMdnsService(h, "_p2ptap-discovery._udp.local", mdnsN)
		if err := s.Start(); err != nil {
			log.Debug("mDNS LAN discovery not active: %v (multicast unavailable, WAN/P2P routing unaffected)", err)
		} else {
			log.Info("mDNS LAN Auto-Discovery enabled")
		}
	}

	macTable := vswitch.NewMACTable()
	obfCfg := cfg.Obfuscation
	packer := obfuscate.NewFramePackerFull(&obfCfg)
	// Padding is capped at the datagram budget derived from the tunnel MTU, so
	// a frame is never inflated past what one transport datagram can carry.
	packer.SetFrameBudget(cfg.MTU)
	packer.SetSourceIdentity(h.ID().String())
	dispatcher := NewStrategyDispatcher(h, cfg.TransportStrategy)
	// SetNode called after node is constructed below (node var not yet in scope here).

	nodeName := cfg.NodeName
	if nodeName == "" || nodeName == "auto" {
		if hostName, err := os.Hostname(); err == nil && hostName != "" {
			nodeName = hostName
		} else {
			nodeName = "p2ptap-node"
		}
	}

	collector.SetNodeInfo(nodeName, h.ID().String(), cfg.TapIP, cfg.TapIPv6, cfg.TransportStrategy)
	collector.SetTAPSelfTest(func() map[string]interface{} {
		if tapDev == nil {
			return map[string]interface{}{"available": false, "detail": "TAP device is nil"}
		}
		return tapDev.SelfTest()
	})

	pskStatus := "🌐 Public (Unencrypted)"
	if cfg.PSK != "" {
		// Accurate wording: the PSK is now folded into the per-peer mesh key
		// schedule (SeqSync HKDF salt), so membership is cryptographically
		// enforced on the direct data path, not just at the relay/peek-map edge.
		pskStatus = "🔐 Encrypted Overlay (PSK-bound mesh)"
	}

	obfsMode := "Disabled"
	if cfg.Obfuscation.Enable {
		obfsMode = fmt.Sprintf("🛡️ Active (rule: %s)", cfg.Obfuscation.PaddingRules)
	}

	// Effective outgoing-SNI display for the WebUI: per-peer suffix mode wins,
	// shown as "*.<suffix> (per-peer)"; else the static name; else none.
	sniDisplay := cfg.Transports.TLSServerName
	if cfg.Transports.TLSSNISuffix != "" {
		sniDisplay = "*." + strings.Trim(cfg.Transports.TLSSNISuffix, ".") + " (per-peer)"
	}
	collector.SetSecurity(pskStatus, obfsMode, computeKeyFingerprint(cfg.NodeKeyFile), sniDisplay)
	// Throughput mode: downsample the per-frame packet-classification
	// bookkeeping from the start (1 = exact, the historical default). The
	// concrete collector is the WebUI StatsCollector; the assertion keeps the
	// node decoupled from the web package (same shape as applyHotReload).
	if sc, ok := collector.(interface{ SetPacketSampleEvery(int) }); ok {
		sc.SetPacketSampleEvery(cfg.StatsSampleEvery)
	}

	node := &Node{
		Host:                 h,
		stunState:            stunState,
		turnState:            turnState,
		DHT:                  kdht,
		Config:               cfg,
		configPtr:            cfgSnapshot,
		advertisedNets:       advertisedNetsSlot,
		TAP:                  tapDev,
		MACTable:             macTable,
		Packer:               packer,
		fragRX:               newFragReassembler(),
		streamGateData:       newStreamGate(maxStreamsPerPeerData),
		streamGateRelay:      newStreamGate(maxStreamsPerPeerRelay),
		streamGateEcho:       newStreamGate(maxStreamsPerPeerEcho),
		streamGateLSA:        newStreamGate(maxStreamsPerPeerLSA),
		streamGateMeta:         newStreamGate(maxStreamsPerPeerMeta),
		streamGateRelayCtrl:    newStreamGate(maxStreamsPerPeerRelayCtrl),
		streamGateTapProbeAck:  newStreamGate(maxStreamsPerPeerTapProbeAck),
		streamGateWebRTCSignal: newStreamGate(maxStreamsPerPeerWebRTCSignal),
		relayDiag:            new(RelayDiag),
		perPeerObf:           *newPeerObfTable(),
		Dispatcher:           dispatcher,
		Collector:            collector,
		IPTracker:            NewIPTrafficTracker(),
		Router:               routing.NewRouter(h.ID()),
		Gateway:              NewGatewayManager(cfg.TapName),
		NFTManager:           NewNFTManager(&cfg.ExitNode),
		relayLatency:         make(map[peer.ID]time.Duration),
		relayAuthInProgress:  make(map[peer.ID]bool),
		relayAuthLastAttempt: make(map[peer.ID]time.Time),
		relayControlHealth:   make(map[peer.ID]relayControlFailureState),
		peerRTT:              make(map[peer.ID]*peerRTTState),
		tapICMPEchoPending:   make(map[tapICMPEchoKey]time.Time),
		directConnected:      make(map[peer.ID]bool),
		aclStats:             newACLStats(),
		dispatchCh:           make(chan dispatchTask, 16384), // 16K frames: EPOLLET edge-triggered drain needs larger headroom
		relayFallbackSem:     make(chan struct{}, 8),         // bounds concurrent relay fallback goroutines
		tapWriteCh:           make(chan tapWriteJob, 4096),   // pooled overlay->TAP write queue (~8 MiB at 2K/frame)
		urgentWriteCh:        make(chan []byte, 128),         // urgent TAP-inject queue (diagnostics)
		urgentDispatchCh:     make(chan dispatchTask, 128),   // urgent SEND queue (symmetric to receive)
		probeReplyCh:         make(chan []byte, 8),           // TAP-probe echo-reply capture (see probeActive)
		parsedListenAddrs:    addrs,                          // transport-filtered listen addrs for roam reconciliation
		probeAckCh:           make(chan uint8, 4),            // TAP-probe peer-side ack (方案 B) + dst-IP flag
		perPeerLastTx:        make(map[peer.ID]uint64),
		perPeerLastRx:        make(map[peer.ID]uint64),
		perPeerTxSpeed:       make(map[peer.ID]uint64),
		perPeerRxSpeed:       make(map[peer.ID]uint64),
		ctx:                  ctx,
		cancel:               cancel,
		startTime:            time.Now(),
		nodeName:             nodeName,
		arpIndex:             &arpIndex{v4: make(map[uint32]arpIndexEntry), v6: make(map[[16]byte]arpIndexEntry)},
		lsaCache:             make(map[peer.ID]*routing.LinkStatePayload),
	}
	node.applyReorderConfig(cfg)
	node.coalescer = newTxCoalescer(node)
	// Seed the LSA sequence counter from wall-clock nanoseconds so a RESTARTED
	// node never re-uses a sequence its peers already recorded (they would
	// reject every LSA from us as stale until CleanStaleNodes purged us, i.e.
	// up to 60s of invisibility after every restart).
	node.lsaSeq.Store(uint64(time.Now().UnixNano()))
	node.relayPool = newRelayStreamPool(ctx, h, node)
	// Boot-relay (relay-over-backbone) uplink pool. The network ID is derived
	// from the configured PSK so cross-boot envelopes carry the right isolation
	// tag; in open mode (no PSK) it is empty and the boot accepts all.
	node.bootRelayConns = make(map[peer.ID]*bootRelayConn)
	node.bootRelayStarted = make(map[peer.ID]uint64)
	node.bootRelayBlacklist = make(map[peer.ID]time.Time)
	node.overlayRelayBlacklist = make(map[peer.ID]time.Time)
	// peerLastRx is an atomic.Pointer (copy-on-write) and needs no
	// initialisation — a nil snapshot is handled by notePeerRx/lastRxFrom.
	node.peerObservedTapMAC = make(map[peer.ID]net.HardwareAddr)
	node.peerTapProbe = make(map[peer.ID]tapProbeOutcome)
	node.bootRelayCtrlStreams = make(map[string]*bootRelayCtrlStream)
	node.bootRelayNetID = routing.NetworkIDFromPSK(node.Config.PSK)
	node.protoTracker = NewProtocolTrafficTracker()
	node.manuallyAuthSubnets = make(map[string]bool)
	node.lsaPool = newLSAStreamPool(node, LSAProtocolID)
	node.metaPool = newLSAStreamPool(node, meta.MetaProtocolID)
	node.echoPool = newLSAStreamPool(node, EchoProtocolID)
	// Echo streams must open within the declared probe budget. The shared pool
	// default (15s) let a cold open to a black-holed peer pin one keepalive
	// probe slot for 15s; pingPongStreamTimeout bounds it to the probe's own
	// stream-creation budget instead.
	node.echoPool.openTimeout = pingPongStreamTimeout
	node.muxEngine = newMuxEngine(node)
	dispatcher.SetNode(node)

	// Ephemeral ECDH(P256) key pair for per-peer obfuscation key agreement.
	// The public key is exchanged during the SeqSync handshake; the derived
	// shared secret is never transmitted, giving forward secrecy without
	// static pre-shared keys.
	if kp, err := obfuscate.GenerateObfKeyPair(); err != nil {
		log.Warn("failed to generate obfuscation ECDH key pair: %v", err)
	} else {
		node.obfKeyPair = kp
	}
	// The ObfType byte written into outgoing frames tells receivers which
	// algorithm family to expect. Payload encryption is applied per-peer at
	// send time (see strategy.go SendToPeer); the packer stays plaintext.
	node.Packer.SetSendAlgo(node.sendAlgo())

	// Expose all known VPN peers (including relay-only ones) to the broadcast
	// fan-out so ARP/NDP reach peers not present in Network().Peers(). Without
	// this, relay-only peers never learn each other's MAC and unicast frames
	// (e.g. pings) stay unresolved.
	node.Dispatcher.SetKnownPeersProvider(func() []peer.ID {
		var peers []peer.ID
		node.peerMeta.Range(func(key, _ any) bool {
			if pID, ok := key.(peer.ID); ok {
				peers = append(peers, pID)
			}
			return true
		})
		return peers
	})

	// Enrich captured TAP frames with from/to peer labels for the WebUI pcap view.
	node.Collector.SetPeerResolver(func(mac net.HardwareAddr) string {
		if len(mac) < 6 {
			return ""
		}
		// Recognize configured local TAP MAC and Windows 02:a9:xx:xx:xx:xx synthetic MACs as "self"
		if bytes.Equal(mac, node.localMAC) || (mac[0] == 0x02 && mac[1] == 0xa9) {
			return "self"
		}
		if isBroadcastOrMulticastMAC(mac) {
			if node.isExitNodeActive() {
				if exitPID := node.Gateway.ActiveExitPeerPID(); exitPID != "" {
					return exitPID.ShortString() + " (exit)"
				}
			}
			return "broadcast"
		}
		if node.MACTable != nil {
			if pid, ok := node.MACTable.Lookup(mac); ok {
				if pid == h.ID() {
					return "self"
				}
				return pid.ShortString()
			}
		}
		if node.isExitNodeActive() {
			if exitPID := node.Gateway.ActiveExitPeerPID(); exitPID != "" {
				return exitPID.ShortString() + " (exit)"
			}
		}
		return ""
	})

	// Feed every known direct peer endpoint to the GatewayManager so that
	// activating an Exit Node installs bypass host routes for all peers at
	// once (including those reached via relay). The peerstore is the
	// authoritative source of direct peer addresses.
	node.Gateway.SetPeerEndpointProvider(func() []string {
		var eps []string
		seen := make(map[string]bool)
		addIP := func(ip net.IP) {
			if ip != nil && !ip.IsLoopback() {
				s := ip.String()
				if !seen[s] {
					seen[s] = true
					eps = append(eps, s)
				}
			}
		}
		for _, pID := range h.Peerstore().Peers() {
			for _, a := range filterUndialableAddrs(h.Peerstore().Addrs(pID)) {
				if ip, err := manet.ToIP(a); err == nil {
					addIP(ip)
				}
			}
		}
		for _, bStr := range cfg.BootstrapPeers {
			if ma, err := multiaddr.NewMultiaddr(bStr); err == nil {
				if ip, err := manet.ToIP(ma); err == nil {
					addIP(ip)
				}
			}
		}
		return eps
	})

	if macSetter, ok := node.TAP.(interface {
		SetMACLookup(func(net.IP) net.HardwareAddr)
	}); ok {
		macSetter.SetMACLookup(func(ip net.IP) net.HardwareAddr {
			_, mac := node.ResolvePeerIDByIP(ip)
			return mac
		})
	}

	// Populate TAP interface state for WebUI diagnostics
	collector.SetTAPState(&observer.TAPStateDTO{
		InterfaceName:   cfg.TapName,
		IPv4:            cfg.TapIP,
		IPv6:            cfg.TapIPv6,
		MAC:             cfg.TapMAC,
		MTU:             cfg.MTU,
		IsUp:            true,
		RouteConfigured: cfg.TapIP != "",
	})

	// Wire collector callbacks so web handlers can resolve peer addresses and
	// trigger Exit Node NAT reconfiguration after hot-reload.
	collector.SetCallbacks(observer.CollectorConfig{
		ResolvePeerAddrs: func(peerIDStr string) []string {
			pid, err := peer.Decode(peerIDStr)
			if err != nil {
				return nil
			}
			var ips []string
			for _, a := range filterUndialableAddrs(h.Peerstore().Addrs(pid)) {
				multiaddr.ForEach(a, func(c multiaddr.Component) bool {
					if c.Protocol().Code == multiaddr.P_IP4 || c.Protocol().Code == multiaddr.P_IP6 {
						ips = append(ips, c.Value())
					}
					return true
				})
			}
			return ips
		},
		OnExitNodeChanged: func() {
			node.applyExitNodeNAT(node.config())
			// Exit-node state changed -> announce updated node info to the
			// peek-map broadcast channel so every other client sees the new state.
			go node.publishPeekMapSelf()
		},
		OnObfuscationChanged: func() {
			cfg := node.config()
			if node.Packer != nil {
				node.applyObfuscationConfig(cfg)
			}
			// Obfuscation/transport state changed -> re-announce node info.
			go node.publishPeekMapSelf()
		},
		OnSubnetsChanged: func() {
			cfg := node.config()
			// Advertised subnets changed -> re-broadcast our LAN subnet
			// advertisements over the peek-map channel so every peer updates its
			// routed subnets / ARP proxy entries for us.
			log.Debug("Advertised subnets changed (%v) — re-announcing over peek-map", cfg.AdvertisedSubnets)
			go node.publishPeekMapSelf()
		},
		OnConfigReload: func(cfg *config.Config) {
			node.applyHotReload(cfg)
		},
		TestPeerMultiaddrs: func(peerIDStr string) []observer.MultiaddrTestResultEntry {
			return node.TestMultiaddrLatency(peerIDStr)
		},
		DiagnoseLink: func(multiaddrStr string) *observer.LinkDiagnosis {
			return node.DiagnoseLink(multiaddrStr)
		},
		ProbePeerEcho: func(peerIDStr string) *observer.PeerEchoResultDTO {
			return node.ProbePeerEcho(peerIDStr)
		},
		ProbePeerEchoAddr: func(peerIDStr string, targetAddrStr string) *observer.PeerEchoResultDTO {
			return node.ProbePeerEchoAddr(peerIDStr, targetAddrStr)
		},
		ProbePeerSpeedTest: func(peerIDStr string) *observer.SpeedTestResultDTO {
			return node.ProbePeerSpeedTest(peerIDStr)
		},
		RecordPeerPing: func(peerIDStr string, rttMillis float64, success bool) {
			pid, err := peer.Decode(peerIDStr)
			if err != nil {
				return
			}
			node.recordPeerRTTProbe(pid, rttSourceLibp2pPing, time.Duration(rttMillis*float64(time.Millisecond)), success)
		},
		ProbeTapForward: func(peerIDStr string) *observer.TapProbeResultDTO {
			pid, err := peer.Decode(peerIDStr)
			if err != nil {
				return &observer.TapProbeResultDTO{PeerID: peerIDStr, Success: false, Error: "invalid peer ID: " + err.Error()}
			}
			res, err := node.ProbeTapForward(pid)
			if err != nil {
				res.Success = false
			}
			return &observer.TapProbeResultDTO{
				PeerID:              res.PeerID,
				PeerName:            res.PeerName,
				TapIP:               res.TapIP,
				Success:             res.Success,
				RTTMills:            res.RTTMills,
				SentBytes:           res.SentBytes,
				ReachedPeerTAP:      res.ReachedPeerTAP,
				MacMismatchDetected: res.MacMismatchDetected,
				ProbeMacUsed:        res.ProbeMacUsed,
				Error:               res.Error,
			}
		},
		ForceSeqSync: func(peerIDStr string) (int, error) {
			return node.ForceSeqSync(peerIDStr)
		},
		AddStaticPeer: func(multiaddrStr string) error {
			normalized, err := config.NormalizePeerAddress(multiaddrStr)
			if err != nil {
				return err
			}
			ma, err := multiaddr.NewMultiaddr(normalized)
			if err != nil {
				return err
			}
			info, err := peer.AddrInfoFromP2pAddr(ma)
			if err != nil {
				return fmt.Errorf("invalid peer multiaddr (must contain /p2p/PeerID): %w", err)
			}
			h.Peerstore().AddAddrs(info.ID, info.Addrs, peerstore.PermanentAddrTTL)
			log.Info("Manually added static peer %s (%v)", info.ID.String(), info.Addrs)
			go node.connectWithRetry(*info, "static-manual", 3*time.Second, 5)
			return nil
		},
		OnSubnetToggle: func(cidr string, enable bool) error {
			if node.Gateway != nil {
				if enable {
					node.manuallyAuthorizeSubnet(cidr)
					gw, _ := node.findSubnetGateway(cidr)
					if gw != "" {
						_, _ = node.Gateway.AddSubnetRoute(cidr, gw)
					}
				} else {
					node.manuallyRevokeSubnet(cidr)
					_, _ = node.Gateway.ToggleSubnetRoute(cidr, false)
				}
				node.reconcileSubnetRoutes()
				node.updateWebCollectorState()
				return nil
			}
			return fmt.Errorf("gateway manager unavailable")
		},
		GetACLStats: func() observer.ACLStatsDTO {
			dto := node.GetACLStats()
			out := observer.ACLStatsDTO{
				Enabled:    dto.Enabled,
				Accepted:   dto.Accepted,
				Dropped:    dto.Dropped,
				UptimeSec:  dto.UptimeSec,
				RuleCount:  dto.RuleCount,
				DefaultAct: dto.DefaultAct,
			}
			out.RuleHits = make([]observer.ACLRuleHit, len(dto.RuleHits))
			for i, h := range dto.RuleHits {
				out.RuleHits[i] = observer.ACLRuleHit{RuleID: h.RuleID, Hits: h.Hits}
			}
			out.RecentDrops = make([]observer.ACLDropDTO, len(dto.RecentDrops))
			for i, d := range dto.RecentDrops {
				out.RecentDrops[i] = observer.ACLDropDTO{
					Time: d.Time, PeerID: d.PeerID, RuleID: d.RuleID, Reason: d.Reason,
					Proto: d.Proto, SrcIP: d.SrcIP, DstIP: d.DstIP, DstPort: d.DstPort, Dir: d.Dir,
				}
			}
			return out
		},
		ProbePeerConnectivity: func(peerIDStr string) *observer.PeerConnectivityResult {
			result := &observer.PeerConnectivityResult{
				PeerID:   peerIDStr,
				ProbedAt: time.Now(),
			}
			var pid peer.ID
			decodedPID, err := peer.Decode(peerIDStr)
			if err == nil {
				pid = decodedPID
			} else if pidStr, ok := peekPeerIDFromList(node.getActivePeers(), peerIDStr); ok {
				if parsed, derr := peer.Decode(pidStr); derr == nil {
					pid = parsed
					result.PeerID = pidStr
				}
			}
			if pid == "" {
				result.Error = fmt.Sprintf("cannot resolve target '%s' to a connected peer ID", peerIDStr)
				return result
			}

			// Bootstrap/relay nodes are pure Circuit-Relay hops: they do NOT register
			// the application data protocol (/p2ptap/application/1.0.0), so probing them with a
			// /p2ptap/application/1.0.0 stream would always fail with "protocols not supported".
			// Treat them as reachable relays and skip the app-layer stream probe.
			if node.isBootstrapPeer(pid) {
				result.RelayOk = true
				result.Reachable = true
				result.Error = ""
				log.Debug("Connectivity probe skipped for bootstrap/relay node %s (relay role, no app protocol)", pid.ShortString())
				return result
			}

			// 1. Multiaddr-level probes (real SYN/TCP-connect RTT per address)
			result.Results = node.TestMultiaddrLatency(peerIDStr)
			for _, r := range result.Results {
				if r.Reachable {
					if r.IsActive {
						result.DirectOk = true
					}
					if r.RTTMs > 0 && (r.RTTMs < result.RTTMs || result.RTTMs == 0) {
						result.RTTMs = r.RTTMs
					}
				}
			}

			// 2. Check if there's a relay path
			if !result.DirectOk {
				relayAddrs := node.SynthesizeRelayCircuitAddrs(pid)
				for _, ra := range relayAddrs {
					ctx, cancel := context.WithTimeout(node.ctx, 3*time.Second)
					start := time.Now()
					err := node.Host.Connect(ctx, peer.AddrInfo{ID: pid, Addrs: []multiaddr.Multiaddr{ra}})
					elapsed := time.Since(start)
					cancel()
					if err == nil {
						result.RelayOk = true
						result.RTTMs = elapsed.Milliseconds()
						result.Reachable = true
						break
					}
				}
			}

			// 3. Stream-level check: open a protocol stream
			checkStream := func() (bool, int64) {
				ctx, cancel := context.WithTimeout(node.ctx, 4*time.Second)
				defer cancel()
				start := time.Now()
				s, err := node.Host.NewStream(ctx, pid, ProtocolID)
				elapsed := time.Since(start).Milliseconds()
				if err != nil {
					return false, 0
				}
				s.Close()
				return true, elapsed
			}

			for i := 0; i < 3; i++ {
				ok, rtt := checkStream()
				if ok {
					result.StreamsOk++
					if rtt > 0 && (rtt < result.RTTMs || result.RTTMs == 0) {
						result.RTTMs = rtt
					}
				} else {
					result.StreamsErr++
				}
			}

			result.Reachable = result.DirectOk || result.RelayOk || result.StreamsOk > 0
			if !result.Reachable {
				result.Error = "peer unreachable via direct or relay paths"
			}
			return result
		},
	})

	if cfg.TapIP != "" {
		cleanIP, _, _ := strings.Cut(cfg.TapIP, "/")
		node.localV4IP = net.ParseIP(cleanIP)
		if _, ipNet, err := net.ParseCIDR(cfg.TapIP); err == nil {
			node.localV4Net = ipNet
		}
	}
	if cfg.TapIPv6 != "" {
		cleanIP, _, _ := strings.Cut(cfg.TapIPv6, "/")
		node.localV6IP = net.ParseIP(cleanIP)
		if _, ipNet, err := net.ParseCIDR(cfg.TapIPv6); err == nil {
			node.localV6Net = ipNet
		}
	}
	if cfg.TapMAC != "" {
		if hw, err := net.ParseMAC(cfg.TapMAC); err == nil {
			node.localMAC = hw
		}
	}
	node.Dispatcher.SetOutgoingStreamHandler(node.handleStream)

	// Set libp2p stream handler. The data handler is per-peer bounded so a
	// stream flood cannot pin a 65 KiB read buffer + goroutine per stream.
	h.SetStreamHandler(ProtocolID, node.gateStream(node.streamGateData, node.handleStream))
	log.Debug("Stream handler registered for protocol: %s", ProtocolID)

	h.SetStreamHandler(LSAProtocolID, node.gateStream(node.streamGateLSA, node.handleLSAStream))
	log.Debug("Stream handler registered for LSA protocol: %s", LSAProtocolID)

	h.SetStreamHandler(OverlayRelayProtocolID, node.gateStream(node.streamGateRelay, node.handleRelayStream))
	log.Debug("Stream handler registered for Overlay Relay protocol: %s", OverlayRelayProtocolID)

	h.SetStreamHandler(RelayCtrlProtocolID, node.gateStream(node.streamGateRelayCtrl, node.handleRelayCtrl))
	log.Debug("Stream handler registered for Relay-Ctrl (control-plane tunnel) protocol: %s", RelayCtrlProtocolID)

	// Echo protocol doubles as the unified liveness/health probe (see
	// peerPingPongLoop); the old separate HealthCheck protocol was removed to
	// avoid two independent per-peer NewStream probe storms every 5s+30s.
	h.SetStreamHandler(EchoProtocolID, node.gateStream(node.streamGateEcho, node.handleEcho))
	log.Debug("Stream handler registered for Echo protocol: %s", EchoProtocolID)

	// 方案 B: peer-side TAP-probe ack. When the peer receives our probe request
	// frame at its TAP write boundary it opens this control stream back to us
	// (tunnelled through relay-ctrl / boot-circuit when needed) so we can tell
	// "frame reached peer TAP but OS didn't answer" from "frame never arrived".
	h.SetStreamHandler(TapProbeAckProtocolID, node.gateStream(node.streamGateTapProbeAck, node.handleTapProbeAck))
	log.Debug("Stream handler registered for TAP-probe ACK protocol: %s", TapProbeAckProtocolID)

	// WebRTC signaling: the responder half of a full-ICE WebRTC upgrade. When a
	// peer cannot be reached directly but IS reachable over a relay, the offerer
	// (higher peer.ID) opens a /p2ptap/webrtc-signal/1.0.0 stream here carrying
	// a real SDP offer; we answer with a full-ICE answer and register the
	// resulting data channel as a direct data path.
	h.SetStreamHandler(WebRTCSignalProtocolID, node.gateStream(node.streamGateWebRTCSignal, node.handleWebRTCSignal))
	log.Debug("Stream handler registered for WebRTC signal protocol: %s", WebRTCSignalProtocolID)

	node.registerSeqSyncHandler()
	log.Debug("Stream handler registered for SeqSync protocol: %s", SeqSyncProtocolID)

	node.registerMetaStreamHandler()
	node.registerPeekMapHandler()

	// Unified mux channels: /p2ptap/ctrl/1.0.0 multiplexes all control
	// protocols onto one stream per peer; /p2ptap/data/1.0.0 multiplexes
	// VTP + relay data. The old per-protocol handlers above remain as
	// fallback for legacy peers that don't support the mux.
	h.SetStreamHandler(MuxControlProtocolID, node.muxEngine.handleControlStream)
	h.SetStreamHandler(MuxDataProtocolID, node.muxEngine.handleDataStream)
	log.Debug("Stream handlers registered for unified mux channels: %s, %s", MuxControlProtocolID, MuxDataProtocolID)

	// Register network event notifier for connection/disconnection logging & state cleanup
	h.Network().Notify(&network.NotifyBundle{
		ConnectedF: func(netw network.Network, conn network.Conn) {
			pID := conn.RemotePeer()
			addrStr := conn.RemoteMultiaddr().String()
			isCircuitRelay := maddrutil.IsCircuitRelay(conn.RemoteMultiaddr())

			// Stamp a new monotonically increasing connection generation so any
			// in-flight DisconnectedF debounce goroutine will not purge this peer.
			node.peerTelemetryMu.Lock()
			gen := node.connGenCounter.Add(1)
			node.connGenerations.Store(pID, gen)
			node.peerTelemetryGenerations.Store(pID, gen)
			node.peerTelemetryMu.Unlock()

			// Protect P2P socket route: when exit node is active, ensure the
			// peer's physical IP has a /32 host route via the physical gateway
			// so P2P traffic does not get sucked into the TAP default route.
			if node.Gateway != nil {
				remoteAddr := conn.RemoteMultiaddr()
				if ip, err := manet.ToIP(remoteAddr); err == nil && !ip.IsLoopback() {
					_ = node.Gateway.ProtectEndpoint(ip.String())
				}
			}

			if isCircuitRelay {
				relayIDs := maddrutil.RelayPeerIDs(conn.RemoteMultiaddr())
				if len(relayIDs) > 1 {
					log.Info("Peer connected via CIRCUIT RELAY: %s via relay %s (ma=%s)", pID.String(), relayIDs[0].String(), addrStr)
				} else {
					log.Info("Peer connected via CIRCUIT RELAY: %s (ma=%s)", pID.String(), addrStr)
				}
				// p2p-circuit provides transparent L3 connectivity, so register
				// it as a direct link for routing purposes.
				rttMs := node.routingPeerLatencyMs(pID)
				node.directConnectedMu.Lock()
				hadDirect := node.directConnected[pID]
				node.directConnectedMu.Unlock()
				if !hadDirect {
					node.Router.UpdateDirectLink(pID, rttMs, routing.LinkCircuit)
					// A new circuit conn supersedes the streams pinned to another
					// relay's conn: autorelay rotates the peer's reservation, so
					// the old relay's conn stays alive until it closes and the
					// lazy stream lifecycle would keep Tx on the outgoing path
					// for the whole overlap.
					node.Dispatcher.PurgeCircuitStreamsExcept(pID, conn)
					if !node.isBootstrapPeer(pID) {
						node.markRelayOnlyPeer(pID)
					}
				}
			} else {
				log.Info("Peer connected DIRECT: %s via %s", pID.String(), addrStr)
				node.directConnectedMu.Lock()
				node.directConnected[pID] = true
				node.directConnectedMu.Unlock()
				node.clearRelayOnlyPeer(pID)
				rttMs := node.routingPeerLatencyMs(pID)
				node.Router.UpdateDirectLink(pID, rttMs, routing.LinkDirect)

				if node.isBootstrapPeer(pID) {
					// relayLatency is keyed by the hop ID that
					// SynthesizeRelayCircuitAddrs looks up under, and only a
					// DIRECT conn to that hop carries the hop's own RTT. The
					// circuit branch of this handler used to feed it, but pID
					// there is the circuit's ENDPOINT, so the value was
					// end-to-end through the hop and the map was keyed on the
					// wrong peer — for the ordinary case the lookup was
					// never satisfied and the "prefer the fastest bridge"
					// ordering in SynthesizeRelayCircuitAddrs stayed dead.
					node.recordRelayLatency(pID, time.Duration(rttMs)*time.Millisecond)
				}

				// Direct link came up: drop any circuit-routed data streams so
				// traffic upgrades to direct IMMEDIATELY. Without this the lazy
				// stream lifecycle (streams are only reopened on write failure)
				// would keep Tx pinned to a healthy circuit stream forever, and
				// the echo/LSA/meta persistent streams would stay on circuit too.
				if node.Dispatcher.PurgeCircuitStreams(pID) > 0 {
					node.lsaPool.Invalidate(pID)
					node.metaPool.Invalidate(pID)
					node.echoPool.Invalidate(pID)
					node.muxEngine.Invalidate(pID)
				}

				// Prime the application-level data streams so the first TAP
				// frame never blocks on a lazy NewStream (100ms-3s). This is no
				// longer "one stream on whichever connection the swarm prefers":
				// PrimeStream now pins one stream to EVERY direct connection
				// (see EnsureStreamsOnAllConns), which is what gives the
				// multipath strategy more than one path to schedule over on a
				// peer reachable over both QUIC and TCP.
				if !node.isBootstrapPeer(pID) {
					node.Dispatcher.PrimeStream(pID)
				}
			}

			// ── Bootstrap peer: PSK auth then peek-map. Stop here. ──────────
			if node.isBootstrapPeer(pID) {
				go func() {
					// Single-flight dedup + retry cooldown via the shared
					// relay-auth claim (see tryClaimRelayAuth in
					// node_connect.go): ConnectedF fires once per transport,
					// and the TAP hot path may nudge the same boot per frame
					// while the boot-relay uplink is down, so every trigger
					// must share one claim + cooldown state.
					if !node.tryClaimRelayAuth(pID) {
						return
					}

					authOK := node.authenticateWithRelay(pID, false)

					node.releaseRelayAuthClaim(pID)

					if !authOK {
						// Auth failed: PSK mismatch, no PSK configured, or exchange
						// error. Do NOT open the peek-map stream — the boot would
						// reject every frame as unauthenticated. The reconnect loop
						// will retry on the next connection.
						log.Warn("PSK auth with bootstrap %s failed — peek-map NOT opened. Check PSK configuration.", pID.ShortString())
						return
					}

					// Open peek-map AFTER auth so boot never receives an
					// unauthenticated frame (boot-side also waits 3 s but
					// serialising here is the belt-and-suspenders guarantee).
					node.ensurePeekMapListener(pID)

					// Establish the boot-relay (relay-over-backbone) uplink.
					node.maybeSpawnBootRelayUplink(pID)

					// Ensure we also hold a QUIC connection to this boot when it
					// advertises one, so boot observes our NAT-mapped QUIC endpoint.
					go node.ensureBootQUICConnection(pID)
				}()
				return
			}

			// ── Non-bootstrap peer: rekey + LSA + snapshot + meta ───────────
			node.clearCachedHandshakeEph(pID)
			node.peerReady.Delete(pID)

			// Trigger metadata sync immediately for circuit-relay peers which may
			// not appear in broadcastMetadata's peer scan at connect time.
			go node.syncMetadataToPeer(pID)

			// ECDH re-key on every (re)connect so both sides converge on the
			// same cipher immediately after a restart.
			go node.triggerPeerRekey(pID)

			// Broadcast our LSA so the new peer learns our current link state.
			go func() {
				node.lsaMu.Lock()
				defer node.lsaMu.Unlock()
				node.lastLSAMu.Lock()
				node.lastLSAJSON = nil // force-send even if content unchanged
				node.lastLSAMu.Unlock()
				node.broadcastLSA(node.nextLSASeq())
			}()

			// Push a full topology snapshot (every third-party LSA we hold) so
			// the new peer converges on the whole mesh without waiting for a
			// change-triggered LSA flood from every other node.
			go node.pushLSASnapshotToPeer(pID)
		},
		DisconnectedF: func(netw network.Network, conn network.Conn) {
			pID := conn.RemotePeer()
			addrStr := conn.RemoteMultiaddr().String()
			remaining := len(netw.ConnsToPeer(pID))

			if remaining > 0 {
				// Recompute from the transports that ACTUALLY remain. The old early
				// return left directConnected=true and the router edge LinkDirect
				// after the direct leg disappeared while a circuit fallback survived.
				hasDirect, hasCircuit := false, false
				for _, remainingConn := range netw.ConnsToPeer(pID) {
					if maddrutil.IsCircuitRelay(remainingConn.RemoteMultiaddr()) {
						hasCircuit = true
					} else {
						hasDirect = true
					}
				}
				// Which leg closed decides the message below: a circuit conn closing
				// while another survives is not a direct→relay downgrade.
				deadIsCircuit := maddrutil.IsCircuitRelay(conn.RemoteMultiaddr())
				rttMs := node.routingPeerLatencyMs(pID)
				node.directConnectedMu.Lock()
				if hasDirect {
					node.directConnected[pID] = true
				} else {
					delete(node.directConnected, pID)
				}
				node.directConnectedMu.Unlock()
				if hasDirect {
					node.clearRelayOnlyPeer(pID)
					node.Router.UpdateDirectLink(pID, rttMs, routing.LinkDirect)
					// Mirror of the downgrade branch below: the conn that closed may
					// have carried streams of its own. Without this a stream pinned
					// to a dead relay hop is retired only on the next failed write.
					node.Dispatcher.PurgeDeadConnStreams(pID, conn)
					node.dropPooledConnStreams(pID, conn)
					if deadIsCircuit {
						log.Info("Relay hop dropped for %s; a direct connection remains (%d total)", pID.String(), remaining)
					} else {
						log.Debug("Transport dropped for %s; a direct connection remains (%d total)", pID.String(), remaining)
					}
				} else if hasCircuit {
					node.Router.UpdateDirectLink(pID, rttMs, routing.LinkCircuit)
					if !node.isBootstrapPeer(pID) {
						node.markRelayOnlyPeer(pID)
					}
					// The mirror of the direct-connect branch in ConnectedF. That one
					// drops circuit streams so a new direct link wins immediately; this
					// one drops the streams pinned to the transport that just closed,
					// so the next Tx re-opens over a surviving path instead of
					// stalling until the 2.5s write deadline fires on a dead conn.
					// The persistent control streams need the same refresh: WithStream
					// only heals them when a send fails, so a quiet control plane would
					// keep them pinned to the dead transport indefinitely.
					node.Dispatcher.PurgeDeadConnStreams(pID, conn)
					node.dropPooledConnStreams(pID, conn)
					if deadIsCircuit {
						log.Info("Relay hop dropped for %s; another circuit path remains (%d total)", pID.String(), remaining)
					} else {
						log.Info("Direct transport unavailable for %s; downgraded to circuit relay (%d remaining)", pID.String(), remaining)
					}
				}
				return
			}

			// All transports gone — debounce: wait 3s to see if a transport comes back
			// (e.g. due to dialInParallel race, transient relay reconnect, or interface flap).
			node.directConnectedMu.Lock()
			delete(node.directConnected, pID)
			node.directConnectedMu.Unlock()

			debounceID := pID
			curGen, _ := node.connGenerations.Load(debounceID)
			go func() {
				time.Sleep(3 * time.Second)
				if latestGen, ok := node.connGenerations.Load(debounceID); ok && latestGen != curGen {
					log.Debug("Peer %s reconnected with new generation, aborting stale disconnect purge", debounceID.String())
					return
				}
				if node.Host.Network().Connectedness(debounceID) == network.Connected ||
					len(node.Host.Network().ConnsToPeer(debounceID)) > 0 ||
					node.hasActiveWebRTCSignalConn(debounceID) {
					log.Debug("Peer %s recovered within debounce window, not purging", debounceID.String())
					return
				}
				log.Info("Peer disconnected: %s via %s (transport lost, cleaning link-state & streams)", debounceID.String(), addrStr)
				node.Router.RemoveDirectLink(debounceID)
				node.MACTable.CleanPeer(debounceID)
				node.Dispatcher.RemovePeer(debounceID)
				node.removePeerObf(debounceID)
				node.forgetPeerTelemetry(debounceID)
				// Drop the peer's self-reported metadata (NodeName, TapIP, TapMAC,
				// AdvertisedSubnets) so a departed peer cannot keep its IP/MAC/subnet
				// reservations alive in the ARP index and the WebUI. The router
				// already handles subnet routing via LSA (RemoveDirectLink above),
				// and the ARP index is rebuilt by deletePeerMeta so the peer's
				// claimed IPs and MACs stop resolving to it. Previously deletePeerMeta
				// was defined but never called, so metadata survived forever: a
				// churn loop of peers each claimed the same subnet CIDR, and the
				// WebUI showed IPs/MACs of peers that had left the mesh for hours.
				node.deletePeerMeta(debounceID)
				// Tear down the Exit Node if the departed peer was the active
				// gateway. Without this the host's default route keeps pointing
				// at a disconnected peer, black-holing all egress until the
				// operator manually clears it. ClearExitNode restores the
				// physical default route so the host is not left without
				// connectivity. The reconciler (OnExitNodeChanged) will re-set
				// the exit node if a different eligible peer becomes available.
				if node.isExitNodeActive() {
					if exitPID := node.Gateway.ActiveExitPeerPID(); exitPID != "" && exitPID == debounceID {
						log.Info("Exit node peer %s disconnected; tearing down default route", debounceID.String())
						// Capture the gateway TAP IPs BEFORE ClearExitNode wipes the
						// bookkeeping, so the re-apply loop can re-install the SAME
						// peer once it reconnects. A transient disconnect must not
						// leave the Exit Node dead until the operator re-selects it.
						exitIP4 := node.Gateway.ActiveExitIP()
						exitIP6 := node.Gateway.ActiveExitIP6()
						_ = node.Gateway.ClearExitNode()
						node.retryExitNodeAfterDisconnect(debounceID, exitIP4, exitIP6)
					}
				}
				// A departed peer has no working path, so it no longer qualifies as
				// "relay-only". Without this the entry survives forever: the upgrade
				// loop keeps dialing it and the ping-pong probe keeps re-establishing
				// a circuit to a peer that left the mesh. markRelayOnlyPeer re-adds
				// it the moment a circuit transport comes back.
				node.clearRelayOnlyPeer(debounceID)
				// Evict stale reconnect throttle entry to prevent unbounded map growth.
				node.reconnectTimeMu.Lock()
				delete(node.lastReconnectTime, debounceID)
				node.reconnectTimeMu.Unlock()
				// Drop cached persistent control streams so the next use re-opens cleanly.
				node.lsaPool.Invalidate(debounceID)
				node.metaPool.Invalidate(debounceID)
				node.echoPool.Invalidate(debounceID)
				node.muxEngine.Invalidate(debounceID)
				// Re-flood LSA so peers drop the now-stale direct edge to this peer
				// instead of holding a phantom link. Fresh seq + reset gossip
				// throttle guarantees propagation even if our neighbour set is
				// otherwise unchanged.
				go func() {
					node.lsaMu.Lock()
					defer node.lsaMu.Unlock()
					node.lastLSAMu.Lock()
					node.lastLSAJSON = nil
					node.lastLSAMu.Unlock()
					node.broadcastLSA(node.nextLSASeq())
				}()
			}()
		},
	})

	// Start Web UI Server if configured. The concrete web objects are created by
	// the cmd layer via the injected MakeInterceptor / StartWebServer hooks, so
	// the domain core never imports the web package.
	if cfg.WebUI.Enable {
		if err := node.SetupWebUI(); err != nil {
			log.Warn("WebUI setup failed: %v", err)
		}
	}

	// Periodic reaper for tunnel-fragment reassembly buffers so an incomplete
	// fragment group (e.g. a dropped QUIC packet) cannot leak memory.
	go func() {
		ticker := time.NewTicker(reasmTimeout)
		defer ticker.Stop()
		for {
			select {
			case <-node.ctx.Done():
				return
			case <-ticker.C:
				node.fragRX.reap()
			}
		}
	}()

	// Periodic reaper for seenOrigins entries. Origins that have not been
	// seen for >5 minutes are evicted to bound memory under peer churn.
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-node.ctx.Done():
				return
			case <-ticker.C:
				cutoff := time.Now().Add(-5 * time.Minute)
				node.seenOrigins.Range(func(key, value any) bool {
					if entry, ok := value.(seenOriginEntry); ok && entry.firstSeen.Before(cutoff) {
						node.seenOrigins.Delete(key)
					}
					return true
				})
			}
		}
	}()

	// Wire the mDNS notifee to the fully-constructed Node so HandlePeerFound can
	// call dialInParallel (relay fallback, backoff, coalescing) instead of raw
	// Host.Connect.
	if mdnsN != nil {
		mdnsN.node.Store(node)
	}

	return node, nil
}

// dropPooledConnStreams drops the cached control streams for pID that are
// pinned to the transport that just closed. DisconnectedF calls it on both
// halves of the remaining>0 split: the pools key their streams by peer, not by
// conn, and a pooled stream only heals when a send fails, so a quiet control
// plane would otherwise keep a stream on a dead transport indefinitely.
// Conn-precise on purpose — Invalidate would also force-close streams still
// riding a surviving connection.
func (node *Node) dropPooledConnStreams(pID peer.ID, deadConn network.Conn) {
	dropped := 0
	if node.lsaPool.DropConnStreams(pID, deadConn) {
		dropped++
	}
	if node.metaPool.DropConnStreams(pID, deadConn) {
		dropped++
	}
	if node.echoPool.DropConnStreams(pID, deadConn) {
		dropped++
	}
	if node.muxEngine.DropConnStreams(pID, deadConn) {
		dropped++
	}
	if dropped > 0 {
		log.Debug("Dropped %d cached control stream(s) for %s pinned to the transport that just closed",
			dropped, pID.String())
	}
}

// verifyTAPMAC aligns cfg.TapMAC with a verified kernel value when the TAP
// backend can provide one.  Returning an error is intentional: continuing with
// a stale configured MAC makes overlay-to-TAP delivery appear successful while
// Linux discards the rewritten Ethernet frame before IP/ARP sees it.
func verifyTAPMAC(cfg *config.Config, dev tap.TAPDevice) error {
	if verifier, ok := dev.(tap.ActualMACProvider); ok {
		actual, err := verifier.ActualMAC()
		if err != nil {
			return fmt.Errorf("read actual MAC for TAP device %q: %w", dev.Name(), err)
		}
		actualAddr, err := net.ParseMAC(actual)
		if err != nil || len(actualAddr) != 6 {
			return fmt.Errorf("TAP device %q reported invalid actual MAC %q", dev.Name(), actual)
		}
		if cfg.TapMAC != "" {
			expected, err := net.ParseMAC(cfg.TapMAC)
			if err != nil || len(expected) != 6 {
				return fmt.Errorf("invalid configured TAP MAC %q", cfg.TapMAC)
			}
			if !bytes.Equal(expected, actualAddr) {
				return fmt.Errorf("TAP MAC mismatch on %q: config requests %s, kernel reports %s; refusing to start because received frames would be rewritten to the wrong destination MAC", dev.Name(), expected, actualAddr)
			}
		}
		cfg.TapMAC = actualAddr.String()
		log.Info("TAP MAC verified on %s: %s", dev.Name(), cfg.TapMAC)
		return nil
	}

	if cfg.TapMAC == "" {
		if devMAC := dev.MAC(); devMAC != "" {
			cfg.TapMAC = devMAC
			log.Info("TAP MAC auto-detected from device %s: %s", dev.Name(), devMAC)
		}
	}
	return nil
}

// SetupWebUI wires the WebUI layer into the node. It is idempotent and only
// acts when the cmd layer has injected the MakeInterceptor / StartWebServer
// hooks (otherwise it is a no-op, e.g. in tests without a web frontend).
// The hooks are supplied by the concrete web package and receive the node's
// observer.Collector, keeping node free of any web import.
func (n *Node) SetupWebUI() error {
	cfg := n.Config
	listenIP := cfg.WebUI.ListenIP
	listenIPv6 := cfg.WebUI.ListenIPv6

	isVirtualV4 := IsVirtualIP(listenIP, cfg.TapIP)
	isVirtualV6 := IsVirtualIP(listenIPv6, cfg.TapIPv6)

	var virtualIP, virtualIPv6, localIP, localIPv6 string

	if isVirtualV4 {
		virtualIP = listenIP
		v4 := net.ParseIP(strings.Split(listenIP, "/")[0]).To4()
		if v4 != nil {
			n.virtualWebUIV4IP = v4
			n.virtualWebUIV4IPUint32 = binary.BigEndian.Uint32(v4)
		}
	} else {
		localIP = listenIP
	}

	if isVirtualV6 {
		virtualIPv6 = listenIPv6
		n.virtualWebUIV6IP = net.ParseIP(strings.Split(listenIPv6, "/")[0])
	} else {
		localIPv6 = listenIPv6
	}

	// 1. Start Userspace Packet Interceptor for any virtual IPs
	if (isVirtualV4 || isVirtualV6) && n.MakeInterceptor != nil {
		n.Interceptor = n.MakeInterceptor(virtualIP, virtualIPv6, cfg.WebUI.Port, n.Collector, cfg, cfg.ConfigPath)
		log.Info("WebUI Virtual IP Interceptor active (v4: %s, v6: %s) on port %d", virtualIP, virtualIPv6, cfg.WebUI.Port)
		if setter, ok := n.TAP.(interface{ SetWebUIIP(string) }); ok {
			if virtualIP != "" {
				setter.SetWebUIIP(virtualIP)
			} else if virtualIPv6 != "" {
				setter.SetWebUIIP(virtualIPv6) // Fallback for platforms that need at least one
			}
		}
	}

	// 2. Start Native OS WebServer for any non-virtual, local IPs (or loopback fallback)
	if n.StartWebServer != nil {
		bindIP := localIP
		if bindIP == "" && (isVirtualV4 || isVirtualV6) {
			// In virtual IP mode, ALSO spin up native webserver on 127.0.0.1 loopback
			// so the local host / tray client / CLI can always reach /api/stats
			bindIP = "127.0.0.1"
		}
		bindIPv6 := localIPv6
		if bindIPv6 == "" || bindIPv6 == "auto" {
			bindIPv6 = "::" // Bind to all IPv6 addresses if not specified
		}
		if bindIP != "" || bindIPv6 != "" {
			log.Info("WebUI listening on (v4: %s, v6: %s) on port %d (native OS stack mode)", bindIP, bindIPv6, cfg.WebUI.Port)
			webSrv, err := n.StartWebServer(n.Collector, bindIP, bindIPv6, cfg.WebUI.Port, cfg, cfg.ConfigPath, nil)
			if err != nil {
				return err
			}
			n.WebSrv = webSrv
		}
	}

	return nil
}

// applyExitNodeNAT installs or tears down the exit-node NAT ruleset from cfg.
// Failures are logged, never swallowed: a silently-failed setup is how an exit
// node ends up with NAT rules installed but no working forwarding, which
// blackholes every byte of client traffic while looking perfectly healthy.
func (n *Node) applyExitNodeNAT(cfg *config.Config) {
	if n.NFTManager == nil || cfg == nil {
		return
	}
	n.NFTManager.UpdateConfig(&cfg.ExitNode)
	if !cfg.ExitNode.Enable {
		if err := n.NFTManager.CleanupExitNodeNAT(); err != nil {
			log.Warn("Exit Node NAT teardown failed: %v", err)
		}
		return
	}
	if err := n.NFTManager.SetupExitNodeNAT(ExitNATParams{
		WANInterface: cfg.ExitNode.WANInterface,
		TapName:      cfg.TapName,
		TapIPv4:      cfg.TapIP,
		TapIPv6:      cfg.TapIPv6,
		MSS:          computeExitMSS(cfg.MTU),
	}); err != nil {
		log.Error("Exit Node NAT setup failed: %v", err)
	}
}

// applySubnetRouterNAT installs or tears down the subnet-router NAT ruleset.
// Reconciled separately from the exit node: the two use different tables and
// different lifecycles, and clearing advertised subnets used to leave
// p2ptap_subnet_nat installed until the host rebooted.
func (n *Node) applySubnetRouterNAT(cfg *config.Config) {
	if n.NFTManager == nil || cfg == nil {
		return
	}
	if len(cfg.AdvertisedSubnets) > 0 {
		// Both TAP networks go in: a subnet router can advertise IPv6 subnets
		// too, and passing only the IPv4 one made every platform that keys NAT
		// on a prefix (Windows, macOS) silently drop the IPv6 half.
		if err := n.NFTManager.SetupSubnetRouterNAT(cfg.TapName, cfg.TapIP, cfg.TapIPv6); err != nil {
			log.Error("Subnet Router NAT setup failed: %v", err)
		}
		return
	}
	if err := n.NFTManager.CleanupSubnetRouterNAT(); err != nil {
		log.Warn("Subnet Router NAT teardown failed: %v", err)
	}
}

// computeExitMSS returns the TCP MSS to clamp on the Exit Node server's
// POSTROUTING chain so client tunnel traffic survives the real (reduced) path
// MTU. We must NOT shrink the client's TAP MTU (#2 is explicitly forbidden), so
// instead we advertise a smaller MSS. The actual wire path is a QUIC stream
// (path MTU ~1200) plus obfuscation framing overhead (15-byte header + 16-byte
// AEAD tag) and IP/TCP headers, so the clamp must subtract that overhead;
// otherwise large TCP segments get fragmented/blackholed through the tunnel and
// web browsing / data exchange on the Exit Node client crawls.
//
// #3: the value accounts for obfuscation overhead rather than lowering the TAP
// MTU.
func computeExitMSS(mtu int) int {
	if mtu <= 0 {
		mtu = 1500
	}
	// The inner TCP segment (inner IP + inner TCP + MSS) travels as the payload
	// of an obfuscate frame, so the shared datagram budget applies to it. The
	// earlier flat "40" covered only the inner IP/TCP and silently skipped the
	// outer IP/UDP/QUIC headers, so it over-advertised the MSS by the transport
	// headers' worth and clamped segments still fragmented.
	payload := obfuscate.MaxPayloadForPathMTU(mtu)
	if payload <= 0 {
		payload = 1500 - obfuscate.HeaderLen
	}
	// 40 (inner IP, v6-safe) + 20 (inner TCP).
	mss := payload - 40 - 20
	if mss < 512 {
		mss = 512
	}
	return mss
}

// obfLabel describes the active obfuscation strategy for informational display
// (peer metadata, seqsync handshake, WebUI stats): rule-based padding when
// enabled, "none" when disabled. The historical mode names (fixed/block/random/
// dynamic/auto) are gone; this is display-only, never read for logic.
func obfLabel(cfg config.ObfuscationConfig) string {
	if cfg.Enable {
		return "rule"
	}
	return "none"
}

func (n *Node) Start() {
	// Subscribe before starting connection work so the stateful AutoNAT event is
	// reflected in WebUI/peer metadata as soon as libp2p has a verdict.
	n.wg.Add(1)
	go n.localReachabilityLoop()

	// TX coalescing flusher: drains per-destination buffers on the rule's
	// max_delay_ms so short unicast frames are merged (avoiding padding) instead
	// of sitting in the buffer until the next TAP read.
	if n.coalescer != nil {
		n.wg.Add(1)
		go func() {
			defer n.wg.Done()
			n.coalescer.run(n.ctx)
		}()
	}

	// Discover server-reflexive addresses via STUN for CGNAT hole punching.
	n.wg.Add(1)
	n.startSTUNBinder(n.ctx)

	// Allocate TURN relay addresses for NAT traversal fallback.
	if len(n.config().TurnServers) > 0 {
		n.wg.Add(1)
		n.startTURNBinder(n.ctx)
	}

	// Connect to Bootstrap Peers with retry
	for _, bStr := range n.Config.BootstrapPeers {
		ma, err := multiaddr.NewMultiaddr(bStr)
		if err != nil {
			log.Debug("Invalid bootstrap multiaddr '%s': %v", bStr, err)
			continue
		}
		info, err := peer.AddrInfoFromP2pAddr(ma)
		if err == nil {
			n.Host.Peerstore().AddAddrs(info.ID, info.Addrs, peerstore.PermanentAddrTTL)
			go n.connectWithRetry(*info, "bootstrap", 5*time.Second, 10)
		}
	}

	// Connect to Static Peers with retry
	for _, sStr := range n.Config.StaticPeers {
		ma, err := multiaddr.NewMultiaddr(sStr)
		if err != nil {
			log.Debug("Invalid static peer multiaddr '%s': %v", sStr, err)
			continue
		}
		info, err := peer.AddrInfoFromP2pAddr(ma)
		if err == nil {
			n.Host.Peerstore().AddAddrs(info.ID, info.Addrs, peerstore.PermanentAddrTTL)
			go n.connectWithRetry(*info, "static", 5*time.Second, 10)
		}
	}

	// Bootstrap the DHT only after one configured discovery peer is live.
	if n.DHT != nil {
		n.dhtBootstrapOnce.Do(func() {
			n.wg.Add(1)
			go n.bootstrapDHTAfterConfiguredPeer()
		})
	}

	// Start TAP Read Pipeline Goroutine
	n.wg.Add(1)
	go n.tapReadLoop()
	log.Debug("TAP read loop started")

	// Start the dedicated normal TAP writer before stream receive handlers can
	// enqueue data-plane frames.
	n.wg.Add(1)
	go n.tapWriteLoop()
	log.Debug("Dedicated TAP write loop started")

	// Start urgent TAP-write loop (priority injection for diagnostics).
	n.wg.Add(1)
	go n.tapWriteUrgentLoop()
	log.Debug("Urgent TAP write loop started")

	// Start urgent dispatch loop (priority SEND queue, symmetric to receive)
	n.wg.Add(1)
	go n.urgentDispatchLoop()
	log.Debug("Urgent dispatch loop started")

	// Start bounded dispatch worker pool for TAP->P2P forwarding
	for i := 0; i < dispatchWorkerCount; i++ {
		n.startDispatchWorker(i)
	}
	log.Debug("Dispatch worker pool started (%d workers, buffer=%d)", dispatchWorkerCount, cap(n.dispatchCh))

	// Start Background MAC Cleaning Goroutine
	n.wg.Add(1)
	go n.macCleanLoop()
	log.Debug("MAC clean loop started")

	// Start persistent bootstrap/relay reconnection loop
	n.wg.Add(1)
	go n.bootstrapKeepAliveLoop()
	log.Debug("Bootstrap keep-alive loop started")

	// Start unified liveness/health probe loop (echo-based, 10s). Replaces the
	// old separate HealthCheck(30s)+PingPong(5s) pair to avoid two independent
	// per-peer NewStream probe storms every cycle.
	n.wg.Add(1)
	go n.peerPingPongLoop()
	log.Debug("Unified ping-pong/health probe loop started")

	// Periodically retry a force-direct dial for peers currently pinned to a
	// relay, so a lost dial race does not become a permanent relay assignment.
	n.wg.Add(1)
	go n.relayOnlyDirectUpgradeLoop()
	log.Debug("Relay-only direct upgrade loop started")

	// Start P2P metadata synchronization loop
	n.wg.Add(1)
	go n.metaSyncLoop()

	// Periodically re-broadcast our own node info through peek-map so peers that
	// missed the initial broadcast window (or joined after we did) still learn
	// our addresses. Without this, a peer behind STUN-blocked NAT that connects
	// 5s after us never hears our announcement and stays stuck on relay until the
	// DHT loop (20s) or a third peer happens to re-announce. 60s is long enough
	// to avoid spam but short enough to converge quickly.
	n.wg.Add(1)
	go n.peekMapAnnounceLoop()

	// Start the relay-control reconciler: brings up the SeqSync cipher + Meta
	// identity for peers reachable ONLY through a relay hop (e.g. A↔C via relay
	// B) so the end-to-end control plane converges even when the two peers are
	// never directly connected. See relay_ctrl.go.
	n.wg.Add(1)
	go n.relayControlReconciler()
	log.Debug("Relay-control reconciler started")
	n.wg.Add(1)
	go n.relayDiagSummaryLoop()
	log.Debug("Metadata synchronization loop started")

	// Start Link-State Advertisement loop
	n.wg.Add(1)
	go n.lsaLoop()
	log.Debug("Link-State Advertisement loop started")

	// Start DHT Discovery Loop based on PSK
	if n.Config.PSK != "" {
		n.wg.Add(1)
		go n.discoveryLoop()
		log.Info("DHT discovery loop started for PSK network")
	} else if len(n.Config.StaticPeers) == 0 {
		// Empty PSK disables the DHT discovery loop entirely (see config.json's
		// _psk_note): the node can then only find peers via mDNS on the local LAN
		// or an explicit static_peers entry. With BOTH empty, a peer behind NAT is
		// simply never discovered, which reads as "peer unreachable" even though
		// the data plane is healthy. Say it out loud instead of failing silently.
		log.Warn("No PSK configured AND no static_peers: DHT discovery disabled, peer discovery is limited to mDNS on the local LAN. " +
			"Peers behind NAT (different networks) will NOT be discoverable. " +
			"Set a shared psk and add a p2ptap-boot relay node to bootstrap_peers, or list peers explicitly in static_peers.")
	}

	// Setup Exit Node NAT or Subnet Router NAT if enabled in config.
	// The two are independent rulesets with independent tables, so apply both
	// rather than treating them as either/or.
	n.applyExitNodeNAT(n.Config)
	n.applySubnetRouterNAT(n.Config)

	// Start roam handling: watch for NIC changes and rotate listeners.
	n.startRoamWatcher()
}

// connectWithRetry attempts to connect to a peer with exponential backoff retry.
// First attempt uses parallel direct+relay racing; subsequent attempts use standard Connect.

// sendAlgo returns the ObfType byte written into frames this node sends. It is
// the strongest algorithm this node is willing to use (first entry of the local
// preference order produced by mySupportedAlgos). Per-peer negotiation may pick
// a weaker common algorithm, but the header ObfType only needs to tell the
// receiver which family to attempt; the actual key is per-peer.
func (n *Node) sendAlgo() byte {
	algos := n.mySupportedAlgos()
	if len(algos) == 0 {
		return obfuscate.ObfAlgoNone
	}
	return algos[0]
}

// newPeerObfTable returns a pointer to an atomic.Pointer pre-loaded with an
// empty per-peer obfuscation table. Returned as *atomic.Pointer (and stored via
// the field's value type by dereferencing) to avoid copying the noCopy guard.
func newPeerObfTable() *atomic.Pointer[map[peer.ID]*PeerObf] {
	p := new(atomic.Pointer[map[peer.ID]*PeerObf])
	m := make(map[peer.ID]*PeerObf)
	p.Store(&m)
	return p
}

// lenOpt returns the length of an optional table pointer (0 if nil), so callers
// can size allocations without a nil check.
func lenOpt(m *map[peer.ID]*PeerObf) int {
	if m == nil {
		return 0
	}
	return len(*m)
}

// (Per-peer obfuscation, encryption, proactive PFS re-keying, and self-healing
// resync routines are defined in node_crypto.go)

// isPeerReady reports whether the mutual "ready" handshake has completed with
// the given peer (both sides exchanged ready acknowledgements). TAP data is only
// sent to a peer once this returns true.
func (n *Node) isPeerReady(p peer.ID) bool {
	if v, ok := n.peerReady.Load(p); ok {
		return v.(*atomic.Bool).Load()
	}
	return false
}

// peerHasCircuitRelayConn reports whether the given peer currently has at least
// one live connection via a circuit-relay path. This is used to shorten retry
// intervals for SeqSync handshakes on relay paths, which are typically more
// unstable (frequent connection resets) and need faster re-key convergence.
func (n *Node) peerHasCircuitRelayConn(p peer.ID) bool {
	for _, conn := range n.Host.Network().ConnsToPeer(p) {
		if maddrutil.IsCircuitRelay(conn.RemoteMultiaddr()) {
			return true
		}
	}
	return false
}

// isResyncLeader reports whether THIS node is the designated initiator of the
// SeqSync (re)key handshake for peer p. Exactly one side of a peer pair is the
// leader (the one whose PeerID string is lexicographically greater), so only
// that side ever opens a handshake stream; the other side only RESPONDS.
//
// Why this matters: when a key desynchronises (or a proactive re-key fires)
// BOTH nodes would otherwise call ForceSyncSeq simultaneously, each opening its
// own stream and minting a fresh one-shot ephemeral key. The two concurrent
// handshake rounds combine into FOUR different ECDH shared-secrets — the
// initiator round uses (L1, M1) while the responder round uses (L2, M2) — so
// each side can end up storing a cipher derived from a DIFFERENT ephemeral pair
// than the peer. The result is a permanent decrypt-fail loop: every frame is
// dropped, which triggers yet another re-key, forever. Leadership guarantees a
// single handshake round and therefore a single shared secret, so both sides
// always converge to matching keys. This is THE mechanism that prevents the
// crossed-handshake divergence — the rekeyPeers single-flight guard only
// serialises rounds WITHIN one node, it does NOT stop two nodes from crossing
// rounds, so leadership (deterministic by PeerID, agreed on both ends) is what
// actually forbids the second stream.
//
// Reachability note: the follower does NOT open its own re-key stream (that
// would cross with the leader's round). Instead the follower nudges the leader
// with a rekeyReq signal (see triggerPeerRekey / sendRekeyRequest); the leader
// answers by opening the single authoritative handshake stream and the follower
// responds. This breaks the old follower-deadlock (a follower seeing dropped
// frames whose leader does not would otherwise never re-handshake) without
// ever running two concurrent rounds. A follower behind a NAT the leader cannot
// dial escalates to a self-initiated handshake after a 30s grace window — a
// rare, ring-absorbed blip, not a permanent loop.
func (n *Node) isResyncLeader(p peer.ID) bool {
	return n.Host.ID().String() > p.String()
}

// markPeerReady records that the mutual readiness handshake completed with the
// given peer, unblocking TAP data transmission to it.
func (n *Node) markPeerReady(p peer.ID) {
	v, _ := n.peerReady.LoadOrStore(p, &atomic.Bool{})
	wasReady := v.(*atomic.Bool).Swap(true)
	// Record handshake convergence latency: time from first SyncSeqToPeer to
	// readiness. Only meaningful for peers we actively tried to handshake with.
	if t, ok := n.seqsyncHandshakeStart.Load(p); ok {
		ms := uint64(time.Since(t.(time.Time)).Milliseconds())
		cv, _ := n.seqsyncConvergeMs.LoadOrStore(p, &atomic.Uint64{})
		cv.(*atomic.Uint64).Store(ms)
		n.seqsyncHandshakeStart.Delete(p)
	}
	// On initial transition to Ready state, immediately trigger metadata sync
	// so the peer's NodeMeta, subnets, and identity converge without race conditions.
	if !wasReady {
		go n.syncMetadataToPeer(p)
	}
}

// maybeMarkReadyOnDecrypt is a self-healing readiness shortcut: the very first
// time we successfully AEAD-decrypt a frame from a peer, we know our RX cipher
// is correct and the peer is transmitting real data — so the link is usable even
// if the "ready" acknowledgement handshake was lost (e.g. a dropped reciprocal
// frame over a relay). This lets traffic flow as soon as one direction actually
// works instead of waiting for an (unreliable) bidirectional ready exchange.
func (n *Node) maybeMarkReadyOnDecrypt(remotePeer peer.ID, ok bool) {
	if !ok {
		return
	}
	if n.isPeerReady(remotePeer) {
		return
	}
	// Only mark ready if we have actually negotiated a cipher for this peer
	// (otherwise a plaintext frame would wrongly flip the bit).
	if n.obfDecryptCipherForPeer(remotePeer) == nil {
		return
	}
	log.Debug("SeqSync: marking %s ready via successful frame decrypt (ready handshake may have been lost)", remotePeer.String())
	n.markPeerReady(remotePeer)
}

// rxGraceKey is the short-lived retention of a peer's full RX cipher set across
// a disconnect, used to absorb frames that arrive late on a lingering old
// connection. It holds the most-recent cipher (primary) AND the entire bounded
// fallback ring so a reconnect can open frames the peer sealed with ANY recent
// generation (see rxKeyGrace on Node).
type rxGraceKey struct {
	primary    obfuscate.ObfCipher // most-recent RX cipher retained across a disconnect
	primaryKey []byte
	ring       []rxRingSlot // ALL recent RX ciphers (DIRECT + CIRCUIT-RELAY generations)
	expires    time.Time
}

// rxKeyGraceTTL bounds how long a cleared RX key is retained as a decryption
// fallback. Long enough to cover a peer that keeps its previous session open
// for a few seconds after we reset (so a re-handshake immediately after a
// disconnect absorbs the stragglers), short enough to preserve forward secrecy.
const rxKeyGraceTTL = 90 * time.Second

// captureRxKeyGrace retains the current RX cipher for peer p briefly after a
// clear (see rxKeyGrace on Node) so a post-clear re-handshake can seed it as a
// decryption fallback for lingering old-connection frames. Host-free: it only
// reads the atomic perPeerObf table, so it is safe to call on a partially-built
// Node (e.g. from removePeerObf, or from tests).
func (n *Node) captureRxKeyGrace(p peer.ID) {
	if cur := n.perPeerObf.Load(); cur != nil {
		if po := (*cur)[p]; po != nil && po.negotiated && po.rxCipher != nil {
			gk := &rxGraceKey{
				primary:    po.rxCipher,
				primaryKey: append([]byte(nil), po.rxKey...),
				expires:    time.Now().Add(rxKeyGraceTTL),
			}
			// Retain the ENTIRE RX fallback ring, not just the last cipher: a
			// peer with several live connections holds one generation per
			// connection and may still be sealing with any of them on a lingering
			// old stream after we reset. Capturing only the last cipher left the
			// others unopenable — the persistent decrypt-fail loop.
			for _, s := range po.rxRing {
				gk.ring = append(gk.ring, rxRingSlot{cipher: s.cipher, key: append([]byte(nil), s.key...)})
			}
			n.rxKeyGrace.Store(p, gk)
		}
	}
	// Sweep expired grace entries on every capture: the map holds RAW AEAD
	// key material for departed peers, and before this the TTL was only ever
	// checked on read — entries (and their keys) lived for the whole process
	// lifetime across churn. Sweeping here (bounded work, runs on disconnect
	// events) keeps the map proportional to recently-disconnected peers.
	now := time.Now()
	n.rxKeyGrace.Range(func(k, v any) bool {
		if gk, ok := v.(*rxGraceKey); ok && !now.Before(gk.expires) {
			n.rxKeyGrace.Delete(k)
		}
		return true
	})
}

// seedPrevRxFromGrace carries the just-cleared RX cipher (if any, and still
// within its TTL) forward as the decryption fallback for a freshly-negotiated
// cipher. Called from negotiateObfWithPeer when a (re)connection negotiates
// after a prior clear, so frames still arriving on a lingering old connection
// can be opened instead of dropped. Returns true if a grace key was seeded.
func (n *Node) seedPrevRxFromGrace(p peer.ID, po *PeerObf) bool {
	g, ok := n.rxKeyGrace.Load(p)
	if !ok {
		return false
	}
	gk := g.(*rxGraceKey)
	if !time.Now().Before(gk.expires) {
		n.rxKeyGrace.Delete(p) // drop the expired key material we just touched
		return false
	}
	// Seed the whole retained ring (dedup handled by pushRxRing) plus the
	// primary cipher, so a post-clear handshake can open frames the peer sealed
	// with ANY recent generation — not just the single last one.
	po.pushRxRing(gk.primary, gk.primaryKey)
	for _, s := range gk.ring {
		po.pushRxRing(s.cipher, s.key)
	}
	log.Debug("SeqSync: seeded RX ring (N=%d, primaryFP=%s) from post-clear grace window for %s — will absorb lingering old-connection frames",
		len(gk.ring)+1, obfuscate.KeyFingerprint(gk.primaryKey), p.String())
	return true
}

// removePeerObf is called when a peer's last transport is lost. Historically it
// wiped the negotiated cipher + RX fallback ring so a reconnect would
// re-negotiate a fresh ECDH key. That wipe was the root cause of the persistent
// "decrypt FAILED … (no fallback — …)" loops seen in production: the peer
// almost always reconnects (DIRECT↔RELAY churn, dial-race flaps) and keeps
// sealing with its CURRENT key for a short window before the opportunistic
// re-handshake converges, but a fresh PeerObf (ring=0) could not open ANY of
// those in-flight / other-connection frames.
//
// We now RETAIN the cipher + ring across the disconnect and only reset the
// per-peer "ready" flag. decryptPeerFrame can therefore open frames the peer
// sealed with ANY recent generation, so a reconnect is seamless and the
// re-handshake merely rotates to a fresh key. The retained cipher is also
// snapshotted into the grace window (below) as a belt-and-suspenders fallback for
// any code path that rebuilds the table without this peer. Forward-secrecy
// impact is negligible: peers are pre-authenticated and the ring is bounded; the
// key is dropped only when rotated out by the ring cap or when the entry is
// garbage-collected.
func (n *Node) removePeerObf(p peer.ID) {
	n.captureRxKeyGrace(p)       // belt-and-suspenders: snapshot the full RX ring
	n.peerReady.Delete(p)        // force TX + handshake to re-confirm readiness on reconnect
	n.clearCachedHandshakeEph(p) // drop the round's ephemeral so the next session mints fresh (PFS)
	n.pushPeerEncryption()

	// Drop per-peer observation maps so they don't grow without bound across
	// peer churn (reconnects, roaming, flap). These are only ever written on
	// inbound frames / probes and were previously never cleaned, leaking memory
	// proportional to the number of distinct peers ever seen. Cleanup here
	// covers every transport-loss path (removePeerObf is the shared chokepoint).
	// PERF: CoW removal. Publish a fresh map without the peer instead of
	// mutating the live one, so the per-frame readers stay lock-free.
	n.peerRxMu.Lock()
	if m := n.peerLastRx.Load(); m != nil {
		if _, ok := (*m)[p]; ok {
			next := make(map[peer.ID]*atomic.Int64, len(*m))
			for k, v := range *m {
				if k != p {
					next[k] = v
				}
			}
			n.peerLastRx.Store(&next)
		}
	}
	n.peerRxMu.Unlock()
	n.peerProbeMu.Lock()
	delete(n.peerObservedTapMAC, p)
	delete(n.peerTapProbe, p)
	n.peerProbeMu.Unlock()
	// Churn cleanup (security-review round): the per-peer dedup window (a few
	// KB each), handshake mutex, anti-replay epoch, and recent-decrypt-error
	// record were never removed on disconnect — a churn loop of fresh
	// keypairs (which the unauthenticated SeqSync/relay-ctrl ingress lets
	// anyone create) grew them unboundedly. All are re-anchored/created
	// lazily on the next handshake, so dropping them here is safe.
	n.dedupPeers.Delete(p)
	n.handshakeMu.Delete(p)
	n.peerLocalEpochs.Delete(p)
	n.peerRxDecryptRecentErrs.Delete(p)
	n.peerDedupDesyncErrs.Delete(p)
	n.peerTxBytes.Delete(p)
	n.peerRxBytes.Delete(p)
	n.decryptResyncCooldown.Delete(p)
	n.rekeyReqCooldown.Delete(p)
	n.lastRekeySuccess.Delete(p)

	// ROUND 8: additional churn cleanup for per-peer maps that were
	// previously never evicted, growing unboundedly under peer churn.
	n.connGenerations.Delete(p)
	n.peerRTTMu.Lock()
	delete(n.peerRTT, p)
	n.peerRTTMu.Unlock()
	// The per-peer speed maps are plain maps shared with the sampling baseline
	// (samplePeerSpeeds) and the Web UI / JNI readers (getPeerSpeed,
	// peerSpeedMeasured), all of which already hold perPeerBytesMu. Dropping an
	// entry without it races: Disconnected fires one callback per dropped
	// connection, so two of them delete the same peer concurrently — a write vs
	// write on the map header (caught by the CI race detector).
	n.perPeerBytesMu.Lock()
	delete(n.perPeerLastTx, p)
	delete(n.perPeerLastRx, p)
	delete(n.perPeerTxSpeed, p)
	delete(n.perPeerRxSpeed, p)
	n.perPeerBytesMu.Unlock()
	bootSkippedOnce.Delete(p)

	// Churn cleanup (perf-review round): per-peer maps written on the frame /
	// keepalive paths that previously survived this chokepoint, growing with
	// every distinct peer ID ever seen. The CoW ones additionally copied the
	// whole map per new peer ON the receive path, so growth also slowed every
	// new peer's first frame. All entries are re-created lazily on the next
	// interaction with the peer.
	n.peerRxMu.Lock()
	if m := n.peerLastUnicastRx.Load(); m != nil {
		if _, ok := (*m)[p]; ok {
			next := make(map[peer.ID]*atomic.Int64, len(*m))
			for k, v := range *m {
				if k != p {
					next[k] = v
				}
			}
			n.peerLastUnicastRx.Store(&next)
		}
	}
	n.peerRxMu.Unlock()
	n.peerRxTransportMu.Lock()
	if m := n.peerRxTransport.Load(); m != nil {
		if _, ok := (*m)[p]; ok {
			next := make(map[peer.ID]*rxTransportInfo, len(*m))
			for k, v := range *m {
				if k != p {
					next[k] = v
				}
			}
			n.peerRxTransport.Store(&next)
		}
	}
	n.peerRxTransportMu.Unlock()
	n.overlayRelayCapable.Delete(p)
	n.relayCtrlSyncAt.Delete(p)
	n.relayHopsMu.Lock()
	delete(n.relayHopsCache, p)
	n.relayHopsMu.Unlock()
	n.relayAuthMu.Lock()
	delete(n.relayAuthLastAttempt, p)
	n.relayAuthMu.Unlock()
	n.relayOnlyMu.Lock()
	delete(n.relayUpgradeLastDirect, p)
	n.relayOnlyMu.Unlock()
	n.mpRepairMu.Lock()
	delete(n.mpRepairNext, p)
	n.mpRepairMu.Unlock()
	// A peer that departs after failed dials kept its string-keyed
	// dial-failure marks forever.
	n.dialFailAddrsMu.Lock()
	delete(n.dialFailAddrs, p)
	n.dialFailAddrsMu.Unlock()
}

// ObfFingerprint returns a short fingerprint of the most recent ephemeral ECDH
// public key actually used in a completed handshake. It changes after every
// (re)connection, which is by design: it is the visible proof that each session
// negotiates a FRESH key (per-handshake forward secrecy). Before any handshake
// has completed it falls back to the node's long-lived key fingerprint. Empty if
// encryption is disabled.
func (n *Node) ObfFingerprint() string {
	if fp := n.handshakeFingerprint.Load(); fp != nil && *fp != "" {
		return *fp
	}
	if n.obfKeyPair == nil {
		return ""
	}
	return n.obfKeyPair.Fingerprint()
}

// setHandshakeFingerprint records the fingerprint of the ephemeral key used in
// the latest completed handshake. Empty values are ignored.
func (n *Node) setHandshakeFingerprint(fp string) {
	if fp == "" {
		return
	}
	n.handshakeFingerprint.Store(&fp)
}

// mintObfHandshakeKey mints a ONE-SHOT ephemeral ECDH key pair for the current
// handshake with peer p and returns it directly to the caller. The caller is
// responsible for passing the SAME pair into negotiateObfWithPeer so the public
// key embedded in the outgoing SeqSync message and the private key used to derive
// the shared secret are guaranteed to match.
//
// The key is NEVER stored in a shared per-peer slot. The previous design stashed
// it in pendingObfKeys (one slot per peer), which was a handshake-timing bug:
// when two handshakes for the same peer ran concurrently (e.g. both sides re-key
// at once, or libp2p opened two streams to the same peer), the second handshake
// overwrote the first's ephemeral key, so one side derived its cipher from the
// wrong private key — a permanently mismatched rxKey/txKey pair that no
// re-handshake could heal (the "Rx decrypt 100% fail, rxKeyFP constant" symptom).
// Carrying the key in the handshake's local scope eliminates that class of bug.
// The returned *ObfKeyPair is nil if key generation fails (callers fall back to
// plaintext or the long-lived node key per StrictKeyNegotiation).
func (n *Node) mintObfHandshakeKey(p peer.ID) *obfuscate.ObfKeyPair {
	if n.obfKeyPair == nil {
		return nil
	}
	kp, err := obfuscate.GenerateObfKeyPair()
	if err != nil {
		log.Warn("SeqSync: failed to mint ephemeral handshake key for %s: %v", p.String(), err)
		return nil
	}
	log.Debug("SeqSync: minted ephemeral handshake key for %s (fp=%s) — used locally for this handshake only", p.String(), kp.Fingerprint())
	return kp
}

// useCachedHandshakeEph returns the ephemeral ECDH key pair to use for the
// CURRENT handshake round with peer p. The FIRST call mints a fresh one-shot key
// and caches it; every SUBSEQUENT call within the same round returns the SAME
// cached pair. Reusing one ephemeral across all sync retries and self-heal
// re-syncs is what makes the negotiated cipher deterministic: because both the
// initiator and the responder hold their cached pair fixed for the whole round,
// the generation derived from (initiator_eph, responder_eph) is identical on
// every attempt — so whichever ack/ready actually traverses a lossy relay, both
// ends converge onto the SAME key instead of racing into divergent generations.
// A nil result (encryption disabled or mint failed) is propagated as-is so both
// sides correctly fall back to plaintext symmetrically.
func (n *Node) useCachedHandshakeEph(p peer.ID) *obfuscate.ObfKeyPair {
	n.cachedHandshakeEphMu.Lock()
	defer n.cachedHandshakeEphMu.Unlock()
	if n.cachedHandshakeEph == nil {
		n.cachedHandshakeEph = make(map[peer.ID]*obfuscate.ObfKeyPair)
	}
	if kp, ok := n.cachedHandshakeEph[p]; ok {
		return kp
	}
	kp := n.mintObfHandshakeKey(p)
	n.cachedHandshakeEph[p] = kp
	return kp
}

// clearCachedHandshakeEph drops the cached handshake ephemeral for p so the NEXT
// round mints a FRESH one-shot key (restoring forward secrecy for the new
// session / rotation). It is called once a round fully completes (both sides have
// exchanged ready) and on peer disconnect. It is intentionally a no-op when
// nothing is cached, and must NOT be called on a lost-ready branch — leaving the
// cache intact there lets the self-heal re-sync reuse the same generation instead
// of re-flipping the peer onto a divergent one.
func (n *Node) clearCachedHandshakeEph(p peer.ID) {
	n.cachedHandshakeEphMu.Lock()
	defer n.cachedHandshakeEphMu.Unlock()
	if n.cachedHandshakeEph != nil {
		delete(n.cachedHandshakeEph, p)
	}
}

// acquireHandshakeLock returns a per-peer mutex that serialises ALL SeqSync
// handshakes (initiator and responder) for the given peer. The caller must call
// the returned release function when the handshake completes. This is what
// prevents two concurrent libp2p connections (DIRECT + CIRCUIT-RELAY) from
// each driving an independent handshake that overwrites the per-peer cipher slot
// with a different ECDH generation — the root cause of "ring=N fundamentally
// divergent key" where neither side's txKey matches the other's rxKey.
func (n *Node) acquireHandshakeLock(p peer.ID) (release func()) {
	mu, _ := n.handshakeMu.LoadOrStore(p, &sync.Mutex{})
	mu.(*sync.Mutex).Lock()
	return func() { mu.(*sync.Mutex).Unlock() }
}

// obfPubFromPair returns the wire public-key bytes for an ephemeral handshake key
// pair, or nil if the pair is nil or cannot be serialised. A nil result means
// "no encryption negotiated" — the peer will fall back to plaintext obfuscation.
func (n *Node) obfPubFromPair(kp *obfuscate.ObfKeyPair) []byte {
	if kp == nil {
		return nil
	}
	b, err := kp.PublicKeyBytes()
	if err != nil {
		log.Warn("SeqSync: failed to serialise ephemeral handshake pubkey: %v", err)
		return nil
	}
	return b
}

// TopologyNode is one node in the mesh topology tree returned by GetTopology.
type TopologyNode struct {
	PeerID   string `json:"peer_id"`
	NodeName string `json:"node_name"`
	TapIP    string `json:"tap_ip"`
	TapIPv6  string `json:"tap_ipv6"`
	TapMAC   string `json:"tap_mac"`
	OSArch   string `json:"os_arch"`
	Version  string `json:"version"`
	Self     bool   `json:"self"`
	Direct   bool   `json:"direct"` // verified live non-circuit transport to self
	Parent   string `json:"parent"` // parent node id in the shortest-path tree ("" for self)
	Depth    int    `json:"depth"`  // hops from self in the SPT (0 = self)
	Relay    bool   `json:"relay"`  // this node is a transit relay for others
	RTT      int64  `json:"rtt"`    // link RTT to parent (ms), 0 for self

	// --- Complex-topology annotations ---------------------------------------
	// The fields above describe a single flat mesh. The ones below describe WHERE
	// a node sits in a multi-cluster deployment (several boots federated over the
	// peek-map backbone, plus static-peer entry points) and HOW its traffic
	// actually travels, which a plain parent/depth tree cannot express.

	// IsBoot marks a bootstrap/relay node: configured in BootstrapPeers,
	// attached after backbone discovery, or self-declared over the peek-map.
	IsBoot bool `json:"is_boot"`
	// Static marks a node configured as a static peer — a dial-direct entry
	// point that works with no boot at all.
	Static bool `json:"static"`
	// Cluster is the peer ID of the boot this node is grouped under (its
	// announcement anchor). Empty when the node is not attached to any boot,
	// which is the normal case for a pure static-peer mesh.
	Cluster string `json:"cluster"`
	// BootHops is how many boot-to-boot backbone hops this node's announcement
	// crossed before reaching us. 0 = same cluster as the boot it was heard
	// from; 1+ = federated in from a remote cluster.
	BootHops int `json:"boot_hops"`
	// TransportPath is the ACTUAL transport currently carrying our OUTBOUND
	// egress to this node: "direct", "circuit-relay", "overlay-relay", or ""
	// when we hold no connection at all (node known only from the link-state
	// graph / peek-map).
	TransportPath string `json:"transport_path"`
	// RelayHop is the peer ID of the overlay relay hop in use, when
	// TransportPath is "overlay-relay". Empty otherwise.
	RelayHop string `json:"relay_hop"`
	// ReturnTransport is the transport this node's INBOUND frames most recently
	// arrived over — the return-side twin of TransportPath. Each node in an
	// asymmetric-routing mesh picks its own egress, so these two routinely
	// disagree (we send it direct while it sends us over a relay, or vice
	// versa); only carrying both makes that readable. Observed from the frames
	// themselves, not inferred. Empty when no inbound frame was seen within the
	// return-path liveness window, i.e. the medium is genuinely unknown.
	ReturnTransport string `json:"return_transport,omitempty"`
	// ReturnRelayHop is the hop that carried this node's last inbound frame,
	// when ReturnTransport is "overlay-relay". Empty otherwise.
	ReturnRelayHop string `json:"return_relay_hop,omitempty"`
}

// TopologyCluster summarises one boot cluster in the mesh. Computed server-side
// so the WebUI does not have to re-derive membership from the node list (and so
// both stay in agreement about what a "cluster" is).
type TopologyCluster struct {
	BootID   string `json:"boot_id"`
	BootName string `json:"boot_name"`
	Members  int    `json:"members"` // nodes grouped under this boot (boot excluded)
	Local    bool   `json:"local"`   // true for the cluster this node itself is in
}

// TopologyEdge is a single undirected link in the link-state graph (populated by
// LSA flooding). Exposed so the WebUI can compute transit relationships: e.g. two
// peers that are both directly connected to self but NOT directly linked to each
// other must have their traffic L2-switched through self.
type TopologyEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
	RTT  int64  `json:"rtt"`
	// Class is the transport quality of the link: "direct" for a real
	// QUIC/TCP connection, "circuit" for a circuit-relayed (or peek-map
	// backfilled) one. Without it the WebUI cannot tell a genuine peer-to-peer
	// edge from a link that only exists through a shared relay.
	Class string `json:"class"`
}

// TopologyResponse is the full mesh topology, rooted at this node, suitable for
// rendering a hierarchical tree where relay nodes appear above the peers they
// transit. Data comes from the link-state graph (populated by LSA flooding) plus
// the per-peer identity table, so it includes nodes not directly connected.
type TopologyResponse struct {
	LocalPeerID string         `json:"local_peer_id"`
	Nodes       []TopologyNode `json:"nodes"`
	Edges       []TopologyEdge `json:"edges"`
	// LocalCluster is the boot this node itself is attached to ("" when running
	// boot-less, e.g. a pure static-peer mesh).
	LocalCluster string `json:"local_cluster"`
	// Clusters lists every boot cluster visible in the mesh, so the WebUI can
	// draw cluster groupings without re-deriving membership.
	Clusters []TopologyCluster `json:"clusters"`
}

// GetTopology builds the full mesh topology rooted at this node. A Dijkstra
// shortest-path tree (weights = link RTT) is computed from self over the
// link-state graph; every node's `parent` is the previous hop on its shortest
// path, which naturally places transit relays above the peers they carry — a
// relayed node hangs under the relay it is reached through.
func (n *Node) GetTopology() TopologyResponse {
	self := n.Host.ID()
	snap := n.Router.GetGraph()

	// Build adjacency (undirected) for Dijkstra + relay detection.
	adj := make(map[peer.ID]map[peer.ID]int64)
	addEdge := func(a, b peer.ID, w int64) {
		if adj[a] == nil {
			adj[a] = make(map[peer.ID]int64)
		}
		adj[a][b] = w
	}
	for _, e := range snap.Edges {
		addEdge(e.From, e.To, e.RTT)
		addEdge(e.To, e.From, e.RTT)
	}
	// Local adjacency is directional evidence. The undirected snapshot's
	// minimum remote RTT must not replace our own connection estimate.
	adj[self] = make(map[peer.ID]int64)
	for id, rtt := range n.Router.BuildLSA(0, routing.NodeIdentity{}).Neighbors {
		if pid, err := peer.Decode(id); err == nil {
			adj[self][pid] = rtt
		}
	}

	// Dijkstra from self.
	dist := map[peer.ID]int64{self: 0}
	parent := map[peer.ID]peer.ID{}
	visited := map[peer.ID]bool{}
	pq := &topoPQ{}
	pq.push(self, 0)
	for pq.Len() > 0 {
		u := pq.pop()
		if visited[u] {
			continue
		}
		visited[u] = true
		for v, w := range adj[u] {
			nd := dist[u] + w
			if cur, ok := dist[v]; !ok || nd < cur {
				dist[v] = nd
				parent[v] = u
				pq.push(v, nd)
			}
		}
	}

	// Assemble identity for every known node (self + learned via LSA/meta).
	meta := map[peer.ID]PeerMeta{}
	n.peerMeta.Range(func(k, v any) bool {
		meta[k.(peer.ID)] = v.(PeerMeta)
		return true
	})

	directSet := adj[self] // nodes one hop from self

	// Cluster/role classification inputs. Built once per call: a node may be a
	// boot because it is configured, because we attached to it after backbone
	// discovery, or because it declared itself over the peek-map.
	staticSet := peerIDSetFromMultiaddrs(n.Config.StaticPeers)
	localCluster := n.localBootCluster()

	resp := TopologyResponse{LocalPeerID: self.String(), LocalCluster: localCluster}
	// Self first. We are, by definition, in our own local cluster and reached
	// over no transport at all.
	resp.Nodes = append(resp.Nodes, TopologyNode{
		PeerID:   self.String(),
		NodeName: n.nodeName,
		TapIP:    stripCIDR(n.Config.TapIP),
		TapIPv6:  stripCIDR(n.Config.TapIPv6),
		TapMAC:   n.Config.TapMAC,
		OSArch:   fmt.Sprintf("%s/%s", runtime.GOOS, runtime.GOARCH),
		Self:     true,
		Depth:    0,
		Cluster:  localCluster,
	})
	// Build a comprehensive, deduplicated list of all known peer IDs:
	// 1. Nodes in link-state graph (snap.Nodes)
	// 2. Nodes with metadata in peerMeta
	// 3. Directly connected nodes in host network
	allNodesMap := make(map[peer.ID]bool)
	allNodesList := make([]peer.ID, 0, len(snap.Nodes)+len(meta)+8)
	for _, pid := range snap.Nodes {
		if pid != self && !allNodesMap[pid] {
			allNodesMap[pid] = true
			allNodesList = append(allNodesList, pid)
		}
	}
	for pid := range meta {
		if pid != self && !allNodesMap[pid] {
			allNodesMap[pid] = true
			allNodesList = append(allNodesList, pid)
		}
	}
	if n.Host != nil {
		for _, pid := range n.Host.Network().Peers() {
			if pid != self && !allNodesMap[pid] {
				allNodesMap[pid] = true
				allNodesList = append(allNodesList, pid)
			}
		}
	}

	// Other nodes.
	for _, pid := range allNodesList {
		if pid == self {
			continue
		}
		tn := TopologyNode{PeerID: pid.String()}
		if m, ok := meta[pid]; ok {
			tn.NodeName = m.NodeName
			tn.TapIP = m.TapIP
			tn.TapIPv6 = m.TapIPv6
			tn.TapMAC = m.TapMAC
			tn.OSArch = m.OSArch
			tn.Version = m.Version
		}
		_, graphAdjacent := directSet[pid]
		tn.Direct = n.isDirectlyConnected(pid)
		if p, ok := parent[pid]; ok {
			tn.Parent = p.String()
			tn.Depth = int(dist[pid]) // depth proxy = cumulative RTT; replaced below
		} else {
			// Fallback parent when node is not yet connected in the LSA link-state graph
			if graphAdjacent || n.Host.Network().Connectedness(pid) != network.NotConnected {
				tn.Parent = self.String()
				tn.Depth = 1
			} else if hop := n.relayHopForTarget(pid); hop != "" {
				tn.Parent = hop.String()
				tn.Depth = 2
				tn.RelayHop = hop.String()
			} else {
				tn.Parent = self.String()
				tn.Depth = 1
			}
		}
		// Compute true hop depth via parent chain.
		if tn.Parent != "" && tn.Parent != self.String() {
			d := 0
			cur := pid
			for cur != self {
				pp, ok := parent[cur]
				if !ok {
					break
				}
				d++
				cur = pp
				if d > 64 {
					break
				}
			}
			if d > 0 {
				tn.Depth = d
			}
		} else if tn.Parent == self.String() {
			tn.Depth = 1
		}
		if p, ok := parent[pid]; ok {
			if w, ok := adj[p][pid]; ok {
				tn.RTT = w
			}
		}
		if tn.RTT == 0 && n.Host != nil {
			if l := n.Host.Peerstore().LatencyEWMA(pid); l > 0 {
				tn.RTT = l.Milliseconds()
			}
		}
		// --- Complex-topology annotations ---
		tn.Static = staticSet[pid]
		origin, haveOrigin := n.lookupPeekMapOrigin(pid)
		_, discoveredBoot := n.discoveredBoots.Load(pid)
		tn.IsBoot = n.isBootstrapPeer(pid) || discoveredBoot || (haveOrigin && origin.IsBoot)
		switch {
		case tn.IsBoot:
			// A boot anchors its own cluster; grouping it under another boot
			// would make a federated backbone look like a hierarchy.
			tn.Cluster = pid.String()
		case haveOrigin:
			tn.Cluster = origin.Via.String()
			tn.BootHops = origin.Hops
		default:
			// Learned directly or via LSA flooding, i.e. it shares our anchor.
			tn.Cluster = localCluster
		}
		tn.TransportPath, tn.RelayHop = n.describeTransportPath(pid)
		// Return side: observed from the inbound frames themselves, so it can
		// legitimately differ from TransportPath in an asymmetric-routing mesh.
		if rt, rh := n.peerRxTransportPath(pid, returnPathAliveWindow); rt != "" {
			tn.ReturnTransport = rt
			if rh != "" {
				tn.ReturnRelayHop = rh.String()
			}
		}
		resp.Nodes = append(resp.Nodes, tn)
	}
	// Mark relay nodes: those that are a parent of some other node (transit).
	relaySet := map[string]bool{}
	for _, tn := range resp.Nodes {
		if tn.Parent != "" {
			relaySet[tn.Parent] = true
		}
	}
	for i := range resp.Nodes {
		if resp.Nodes[i].Parent != "" { // only non-root can be a relay parent
			resp.Nodes[i].Relay = relaySet[resp.Nodes[i].PeerID]
		}
	}
	// Expose the raw link-state edges so the WebUI can derive transit/L2-switch
	// relationships (e.g. self forwarding between two direct-but-not-linked peers).
	existingEdges := make(map[string]bool)
	for _, e := range snap.Edges {
		resp.Edges = append(resp.Edges, TopologyEdge{
			From:  e.From.String(),
			To:    e.To.String(),
			RTT:   e.RTT,
			Class: linkClassName(e.Class),
		})
		existingEdges[e.From.String()+"|"+e.To.String()] = true
		existingEdges[e.To.String()+"|"+e.From.String()] = true
	}
	// Also ensure direct links from self to any active direct peer are present in Edges
	for _, tn := range resp.Nodes {
		if !tn.Self && tn.Parent == self.String() {
			if !existingEdges[self.String()+"|"+tn.PeerID] {
				resp.Edges = append(resp.Edges, TopologyEdge{
					From:  self.String(),
					To:    tn.PeerID,
					RTT:   tn.RTT,
					Class: "direct",
				})
				existingEdges[self.String()+"|"+tn.PeerID] = true
				existingEdges[tn.PeerID+"|"+self.String()] = true
			}
		}
	}
	resp.Clusters = summariseClusters(resp.Nodes, localCluster)
	return resp
}

// linkClassName renders a routing link class for the topology API.
func linkClassName(c routing.LinkClass) string {
	if c == routing.LinkCircuit {
		return "circuit"
	}
	return "direct"
}

// peerIDSetFromMultiaddrs extracts the peer IDs out of a list of /p2p/ suffixed
// multiaddrs (config entries), tolerating malformed or suffix-less values.
func peerIDSetFromMultiaddrs(specs []string) map[peer.ID]bool {
	out := make(map[peer.ID]bool, len(specs))
	for _, s := range specs {
		ma, err := multiaddr.NewMultiaddr(s)
		if err != nil {
			continue
		}
		info, err := peer.AddrInfoFromP2pAddr(ma)
		if err != nil {
			continue
		}
		out[info.ID] = true
	}
	return out
}

// localBootCluster reports which boot this node is anchored to, i.e. the cluster
// it belongs to in a multi-boot deployment.
//
// A CONNECTED boot always wins over a merely configured one: a node listing
// several boots is only actually a member of the cluster(s) it reached, and the
// topology view must not claim membership of a cluster whose boot is down.
// Configured boots are preferred over backbone-discovered ones, because
// discovered boots are joined to gain reachability, not to change our home
// cluster. Returns "" when the node runs boot-less (pure static-peer mesh).
func (n *Node) localBootCluster() string {
	var firstConfigured peer.ID
	for _, bStr := range n.Config.BootstrapPeers {
		ma, err := multiaddr.NewMultiaddr(bStr)
		if err != nil {
			continue
		}
		info, err := peer.AddrInfoFromP2pAddr(ma)
		if err != nil {
			continue
		}
		if firstConfigured == "" {
			firstConfigured = info.ID
		}
		if n.Host.Network().Connectedness(info.ID) != network.NotConnected {
			return info.ID.String()
		}
	}
	if firstConfigured != "" {
		return firstConfigured.String()
	}
	// No configured boot at all: fall back to a discovered one we did attach to,
	// so a node bootstrapped purely off a backbone announcement still reports a
	// cluster instead of looking unanchored.
	var discovered string
	n.discoveredBoots.Range(func(k, _ any) bool {
		pid := k.(peer.ID)
		if n.Host.Network().Connectedness(pid) != network.NotConnected {
			discovered = pid.String()
			return false
		}
		return true
	})
	return discovered
}

// describeTransportPath reports how OUR OUTBOUND TRAFFIC to pID actually travels
// right now, and (for overlay-relayed peers) through which hop. This is the
// egress half only — it is computed from our route table plus our live libp2p
// connections. The return half (how pID's frames reach US) is observed from the
// frames themselves and is exposed separately as ReturnTransport / ReturnRelayHop
// via peerRxTransportPath; in an asymmetric-routing mesh the two differ.
//
// Order matters: an overlay relay hop is checked FIRST because a relay-only peer
// can simultaneously have a circuit-relay libp2p connection registered as a
// "direct" link — reporting that would hide the overlay hop actually carrying
// the data frames.
func (n *Node) describeTransportPath(pID peer.ID) (path string, relayHop string) {
	_, relayFailed := n.recentRelayControlFailure(pID, relayFailureResetWindow)
	if hop := n.relayHopForTarget(pID); hop != "" {
		// Route knowledge alone is not transport evidence. The periodic echo
		// keeps peerLastRx fresh for a healthy idle overlay path, while a broken
		// RelayCtrl/SeqSync path naturally ages out instead of remaining labelled
		// as a working relay forever.
		if !relayFailed && n.isPeerReady(pID) && n.peerRxWithin(pID, 45*time.Second) {
			return "overlay-relay", hop.String()
		}
	}
	sig := n.deriveConnSignals(pID)
	if sig.hasDirect {
		return "direct", ""
	}
	if sig.hasRelay && !relayFailed {
		return "circuit-relay", ""
	}
	return "", ""
}

// localReachabilityLoop consumes libp2p AutoNAT's stateful reachability event.
// Unlike the old heuristic ("any direct outbound peer means public"), this is
// based on an external dial-back and therefore actually proves public ingress.
func (n *Node) localReachabilityLoop() {
	defer n.wg.Done()
	sub, err := n.Host.EventBus().Subscribe(new(event.EvtLocalReachabilityChanged))
	if err != nil {
		log.Warn("AutoNAT reachability subscription failed: %v", err)
		return
	}
	defer sub.Close()
	for {
		select {
		case raw, ok := <-sub.Out():
			if !ok {
				return
			}
			if ev, ok := raw.(event.EvtLocalReachabilityChanged); ok {
				n.localReachability.Store(int32(ev.Reachability))
			}
		case <-n.ctx.Done():
			return
		}
	}
}

// summariseClusters counts membership per boot cluster. Members exclude the boot
// itself so the number reads as "clients in this cluster".
func summariseClusters(nodes []TopologyNode, localCluster string) []TopologyCluster {
	names := map[string]string{}
	members := map[string]int{}
	order := []string{}
	for _, tn := range nodes {
		if tn.IsBoot {
			names[tn.PeerID] = tn.NodeName
		}
	}
	for _, tn := range nodes {
		if tn.Cluster == "" {
			continue
		}
		if _, seen := members[tn.Cluster]; !seen {
			order = append(order, tn.Cluster)
			members[tn.Cluster] = 0
		}
		if tn.PeerID == tn.Cluster {
			continue // the boot itself is the anchor, not a member
		}
		members[tn.Cluster]++
	}
	out := make([]TopologyCluster, 0, len(order))
	for _, id := range order {
		out = append(out, TopologyCluster{
			BootID:   id,
			BootName: names[id],
			Members:  members[id],
			Local:    id == localCluster,
		})
	}
	return out
}

// stripCIDR returns the bare address without its /mask suffix.
func stripCIDR(cidr string) string {
	if i := indexByte(cidr, '/'); i >= 0 {
		return cidr[:i]
	}
	return cidr
}

func indexByte(s string, b byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == b {
			return i
		}
	}
	return -1
}

// topoPQ is a tiny integer-weight priority queue for Dijkstra.
type topoPQ struct {
	items []topoPQItem
}
type topoPQItem struct {
	id   peer.ID
	dist int64
}

func (q *topoPQ) Len() int { return len(q.items) }
func (q *topoPQ) push(id peer.ID, d int64) {
	q.items = append(q.items, topoPQItem{id, d})
	// simple bubble-up (graph is tiny: a few hundred nodes at most)
	i := len(q.items) - 1
	for i > 0 {
		p := (i - 1) / 2
		if q.items[p].dist <= q.items[i].dist {
			break
		}
		q.items[p], q.items[i] = q.items[i], q.items[p]
		i = p
	}
}
func (q *topoPQ) pop() peer.ID {
	if len(q.items) == 0 {
		return ""
	}
	top := q.items[0]
	last := len(q.items) - 1
	q.items[0] = q.items[last]
	q.items = q.items[:last]
	// bubble-down
	i := 0
	for {
		l, r := 2*i+1, 2*i+2
		small := i
		if l < len(q.items) && q.items[l].dist < q.items[small].dist {
			small = l
		}
		if r < len(q.items) && q.items[r].dist < q.items[small].dist {
			small = r
		}
		if small == i {
			break
		}
		q.items[small], q.items[i] = q.items[i], q.items[small]
		i = small
	}
	return top.id
}

// obfStateForPeer returns the negotiated obfuscation state for a single peer,
// suitable for embedding in the per-peer WebUI payload.
func (n *Node) obfStateForPeer(p peer.ID) (negotiated bool, algo string, encrypted bool) {
	po := n.peerObf(p)
	if po == nil {
		return false, "none", false
	}
	return po.negotiated, obfuscate.AlgoName(po.algo), po.algo != obfuscate.ObfAlgoNone
}

// keyFingerprint returns a short, human-comparable fingerprint of a raw AEAD key
// (or any public key bytes): the first 8 hex characters of its SHA-256. Empty
// input yields an empty string. Used by the WebUI "negotiated key" panel so an
// operator can confirm each peer pair got a distinct cipher.
func keyFingerprint(raw []byte) string {
	if len(raw) == 0 {
		return ""
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])[:8]
}

// shortProtoID renders a libp2p protocol ID for the WebUI: "/tls/1.0.0" →
// "tls", "/yamux/1.0.0" → "yamux". Empty stays empty.
func shortProtoID(id string) string {
	s := strings.Trim(id, "/")
	if i := strings.IndexByte(s, '/'); i >= 0 {
		s = s[:i]
	}
	return s
}

// pushPeerEncryption publishes a snapshot of every connected peer's
// encryption/obfuscation state to the WebUI collector. Peers with no negotiated
// cipher are reported as "none" (plaintext obfuscation). Cheap: called only
// on handshake changes, not per packet.
func (n *Node) pushPeerEncryption() {
	tbl := n.perPeerObf.Load()
	negotiated := make(map[peer.ID]*PeerObf, lenOpt(tbl))
	if tbl != nil {
		for p, po := range *tbl {
			negotiated[p] = po
		}
	}

	seen := make(map[peer.ID]struct{}, len(negotiated))
	// Map each connected peer to the remote address(es) (IP:port) it reached us
	// from, so the SNI observed in its ClientHello (keyed by the same IP:port,
	// see p2ptls sni.go) can be attributed back to it for display. Keying by
	// IP:port, not just IP, avoids misattributing two distinct peers that share
	// one NAT egress address (their ephemeral source ports differ per link).
	hostByPeer := make(map[peer.ID][]string)
	// Per-peer live connections with what was ACTUALLY negotiated on each
	// (security handshake / muxer / transport / dial direction). The WebUI
	// renders this so "why is the SNI empty" answers itself: Noise has no
	// ClientHello, and an outbound-only peer never got a chance to present its
	// SNI to us.
	connsByPeer := make(map[peer.ID][]observer.PeerConnStateDTO)
	if n.Host != nil && n.Host.Network() != nil {
		for _, c := range n.Host.Network().Conns() {
			if ra := c.RemoteMultiaddr(); ra != nil {
				// IP:port (not just IP) so two peers behind one NAT egress are
				// not conflated; matches the ClientHello key in p2ptls sni.go.
				if na, err := manet.ToNetAddr(ra); err == nil {
					host := na.String()
					p := c.RemotePeer()
					cst := c.ConnState()
					st := c.Stat()
					connsByPeer[p] = append(connsByPeer[p], observer.PeerConnStateDTO{
						Transport:  cst.Transport,
						Security:   shortProtoID(string(cst.Security)),
						Muxer:      shortProtoID(string(cst.StreamMultiplexer)),
						Inbound:    st.Direction == network.DirInbound,
						Limited:    st.Limited,
						RemoteAddr: host,
					})
					// De-dup host per peer.
					dup := false
					for _, h := range hostByPeer[p] {
						if h == host {
							dup = true
							break
						}
					}
					if !dup {
						hostByPeer[p] = append(hostByPeer[p], host)
					}
				}
			}
		}
	}
	var observedSNIs map[string]string
	if len(hostByPeer) > 0 {
		observedSNIs = p2ptls.InboundServerNames()
	}
	peerSNI := func(p peer.ID) string {
		for _, h := range hostByPeer[p] {
			if s, ok := observedSNIs[h]; ok && s != "" {
				return s
			}
		}
		return ""
	}

	snapshot := make([]observer.PeerObfInfoDTO, 0, len(negotiated))
	pskReq := n.pskRequired()
	for p, po := range negotiated {
		seen[p] = struct{}{}
		snapshot = append(snapshot, observer.PeerObfInfoDTO{
			PeerID:              p.String(),
			Negotiated:          po.negotiated,
			Algo:                obfuscate.AlgoName(po.algo),
			Encrypted:           po.algo != obfuscate.ObfAlgoNone,
			TxKeyFP:             keyFingerprint(po.txKey),
			RxKeyFP:             keyFingerprint(po.rxKey),
			ConnEpoch:           po.peerEpoch,
			LocalEpoch:          po.localEpoch,
			PFS:                 len(po.pfsPubKey) > 0,
			PFSPubKeyFP:         keyFingerprint(po.pfsPubKey),
			HandshakeServerName: peerSNI(p),
			PSKRequired:         pskReq,
			PSKVerified:         po.negotiated && po.txCipher != nil,
			Conns:               connsByPeer[p],
		})
	}
	// Also surface connected peers that never negotiated (unencrypted).
	// Guard the Host access: a partially-built Node (e.g. in unit tests) may
	// have no Host yet, and we must not panic pushing encryption state.
	if n.Host != nil && n.Host.Network() != nil {
		for _, c := range n.Host.Network().Conns() {
			p := c.RemotePeer()
			if _, ok := seen[p]; ok {
				continue
			}
			seen[p] = struct{}{}
			snapshot = append(snapshot, observer.PeerObfInfoDTO{
				PeerID:              p.String(),
				Negotiated:          false,
				Algo:                "none",
				Encrypted:           false,
				HandshakeServerName: peerSNI(p),
				PSKRequired:         pskReq,
				PSKVerified:         false,
				Conns:               connsByPeer[p],
			})
		}
	}
	if n.Collector != nil {
		n.Collector.SetPeerEncryption(snapshot)
	}
}

const (
	// Per-step caps for Node.Close. They are additive, so keep the sum small:
	// the Android VpnService blocks its single lifecycle thread (and with it
	// the stop button and the notification) for the whole of Close.
	teardownTAPTimeout     = 3 * time.Second
	teardownWebTimeout     = 2 * time.Second
	teardownHostTimeout    = 5 * time.Second
	teardownPoolsTimeout   = 2 * time.Second
	teardownWorkersTimeout = 5 * time.Second
)

func (n *Node) Close() error {
	// Close may be reached from several paths (signal handler, tray exit, web
	// shutdown). Guard so the underlying TAP/Host closers run exactly once.
	alreadyClosed := true
	n.closeOnce.Do(func() { alreadyClosed = false })
	if alreadyClosed {
		return nil
	}
	log.Info("Shutting down node...")
	if n.Gateway != nil {
		_ = n.Gateway.ClearExitNode()
	}
	// Tear down our own NAT rulesets too. Without this every restart of an exit
	// node re-appended a duplicate MASQ rule on top of the previous run's, and a
	// node decommissioned between runs kept masquerading after it stopped.
	if n.NFTManager != nil {
		if err := n.NFTManager.CleanupAllNAT(); err != nil {
			log.Warn("NAT teardown on shutdown failed: %v", err)
		}
	}
	n.cancel()
	n.stopInboundStreamAdmission()
	// Close mux handler admission before the shutdown wait begins. The mux
	// stream readers are reset by the cancelled node context; handlers already
	// admitted are accounted for by muxEngine.waitHandlers below.
	if n.muxEngine != nil {
		n.muxEngine.stopHandlers()
		n.muxEngine.stopControlStreams()
		n.muxEngine.stopDataStreams()
	}

	// Wake any blocked boot-relay control-stream readers (SeqSync/Meta/Echo
	// handlers, or a metaPool client awaiting a reply) BEFORE the pool
	// invalidations below. Those readers hold the pool's per-peer lock while
	// blocked in Read, and metaPool.InvalidateAll takes that same lock — if we
	// did not close the streams first, Close would deadlock on its own shutdown.
	// Snapshot first, then Close (which re-takes bootRelayCtrlMu), so we never
	// hold the lock re-entrantly.
	n.bootRelayCtrlMu.Lock()
	ctrlStreams := make([]*bootRelayCtrlStream, 0, len(n.bootRelayCtrlStreams))
	for _, st := range n.bootRelayCtrlStreams {
		ctrlStreams = append(ctrlStreams, st)
	}
	n.bootRelayCtrlMu.Unlock()
	for _, st := range ctrlStreams {
		_ = st.Close()
	}
	n.closeAllWebRTCSignalConns()

	n.stopRoamWatcher()

	// The TURN binder owns relay sockets registered with libp2p. Let it send
	// allocation deallocations and unregister listeners before Host.Close.
	if done := n.turnBinderDone; done != nil {
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			log.Warn("TURN binder did not finish resource cleanup within 15s; continuing shutdown")
		}
	}

	// Each teardown step is bounded so a blocking Close (notably libp2p's
	// Host.Close, which can hang on Windows while QUIC connections are still
	// draining) cannot keep the process alive after the user exits the tray,
	// and — more importantly for Android — cannot wedge the VpnService: the
	// engine holds its global mutex for the whole of this function, so every
	// second here is a second the stop button, the notification and every
	// stats query stay stuck. The caps are deliberately small and ADDITIVE;
	// they used to be 8s each across eight steps, a ~64s tail.
	closeWithTimeout := func(name string, timeout time.Duration, fn func() error) {
		done := make(chan struct{})
		go func() { _ = fn(); close(done) }()
		select {
		case <-done:
		case <-time.After(timeout):
			log.Warn("Close step %q timed out after %s, forcing shutdown", name, timeout)
		}
	}

	// TAP is closed FIRST: on Android closing the tunnel fd is what tears the
	// VPN interface down, so the interface must not wait behind the WebUI
	// teardown. It is safe — closing the device also unblocks the tap read
	// loop (device-style readers block in Read with no deadline until the
	// device closes), and the write-into-a-destroyed-device races this
	// ordering used to create (NULL Wintun session → native crash; handle
	// reuse on TAP-Win32) are eliminated at the device layer: Wintun and
	// WindowsTAP carry a closed flag and every I/O path refuses once it is
	// set, so a late tapWrite from a stream handler still draining after this
	// point simply returns an error.
	if n.TAP != nil {
		closeWithTimeout("tap", teardownTAPTimeout, n.TAP.Close)
	}
	if n.WebSrv != nil {
		closeWithTimeout("web", teardownWebTimeout, n.WebSrv.Close)
	}
	// The relay pool owns persistent libp2p streams and its write loops may be
	// inside Host.NewStream. Cancel and fully drain it while the Host is still
	// usable; shutdown closes admission and cancels all writers before waiting,
	// so teardown latency is bounded by the slowest in-flight stream operation
	// rather than the sum across peers. Do not put this behind closeWithTimeout:
	// proceeding to Host.Close after a pool timeout would violate the pool's
	// required lifecycle ordering and race its remaining Host operations.
	if n.relayPool != nil {
		n.relayPool.shutdown()
	}
	closeWithTimeout("host", teardownHostTimeout, n.Host.Close)

	// The four control-stream pools are independent of each other, so tear them
	// down in parallel: each can burn its whole cap per parked peer (a stream
	// owner blocked in ReadFrame holding the peer mutex), which is what made
	// Android stop take tens of seconds serially. Invalidate still self-heals
	// the parked owner — bounded peer-mutex wait plus force close — and every
	// step remains bounded so a future blocking primitive cannot resurrect an
	// unbounded Close.
	poolsDone := make(chan struct{})
	go func() {
		defer close(poolsDone)
		steps := []func() error{
			func() error { n.lsaPool.InvalidateAll(); return nil },
			func() error { n.metaPool.InvalidateAll(); return nil },
			func() error { n.echoPool.InvalidateAll(); return nil },
			func() error { n.muxEngine.InvalidateAll(); return nil },
		}
		var poolWG sync.WaitGroup
		poolWG.Add(len(steps))
		for _, step := range steps {
			go func(fn func() error) {
				defer poolWG.Done()
				_ = fn()
			}(step)
		}
		poolWG.Wait()
	}()
	select {
	case <-poolsDone:
	case <-time.After(teardownPoolsTimeout):
		log.Warn("Close step %q timed out after %s, forcing shutdown", "control pools", teardownPoolsTimeout)
	}

	// Wait for all worker goroutines (stream readers, dispatch loops, etc.) to
	// exit. Bound it with a timeout: if a stream reader is stuck in ReadFrame
	// after the host was force-closed, we must not block shutdown forever.
	// An unbounded Wait() here previously caused repeated test invocations
	// (e.g. `go test -count=N`) to hang for tens of seconds and overlap,
	// corrupting subsequent overlay setup.
	wgDone := make(chan struct{})
	go func() {
		n.webrtcSignalAcceptWG.Wait()
		n.wg.Wait()
		if n.muxEngine != nil {
			n.muxEngine.waitHandlers()
			n.muxEngine.waitControlStreams()
			n.muxEngine.waitDataStreams()
		}
		n.waitInboundStreams()
		close(wgDone)
	}()
	select {
	case <-wgDone:
	case <-time.After(teardownWorkersTimeout):
		log.Warn("Waiting for worker goroutines timed out after %s, forcing shutdown", teardownWorkersTimeout)
	}
	// Stop the stats collector's speed ticker so it doesn't keep ticking on a
	// dead collector. This is the only place a node stops its own collector, so
	// it is called at most once here: the WebUI StatsCollector's Stop is
	// close(s.done) with no once-guard, so a second Stop would panic.
	if n.Collector != nil {
		type stoppable interface{ Stop() }
		if sc, ok := n.Collector.(stoppable); ok {
			sc.Stop()
		}
	}
	// Stop the interceptor's session sweeper goroutine.
	type closable interface{ Close() error }
	if n.Interceptor != nil {
		if cf, ok := n.Interceptor.(closable); ok {
			_ = cf.Close()
		}
	}
	log.Info("Node stopped")
	return nil
}
