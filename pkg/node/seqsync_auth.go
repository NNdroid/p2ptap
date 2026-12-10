package node

import (
	"encoding/binary"
	"fmt"
	"time"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/peer"

	"p2ptap/pkg/obfuscate"
)

// AUTHENTICATED KEY EXCHANGE for the SeqSync obfuscation handshake.
//
// Threat model. SeqSync derives the per-peer AEAD key from an ECDH over each
// side's offered ObfPub, and ObfPub travels as plaintext JSON. Over a relay-ctrl
// tunnel the libp2p transport authenticates the RELAY HOP, not the ORIGIN: the
// hop is authenticated, the "Origin: A" header claim is an application-level
// assertion. So a transit hop sitting between A and C can substitute its OWN
// ephemeral key for A's ObfPub in one direction and for C's in the other, finish
// two independent ECDHs, and end up on two separate sessions it can both
// decrypt — a full man-in-the-middle of the encrypted TAP link.
//
// A PSK-keyed MAC over ObfPub cannot close this: the PSK is shared with every
// mesh member, relays included, so a PSK-holding hop forges it. The only
// per-side secret a hop does NOT hold is the origin's libp2p IDENTITY private
// key, so that is what binds the key exchange to the origin:
//
//	sig = identity_priv_A( obfPubSigDomain || ObfPub )
//
// A hop without A's identity key cannot sign, so it cannot substitute a key and
// get it accepted. Origin spoofing (who is speaking) is a different claim and is
// already closed by the PSK-HMAC stamp in relay_ctrl_attest.go; this closes the
// key-exchange MITM (what key the speaker is offering). Together the two make
// the tunnel carry an authentic key exchange: the stamp authenticates the
// identity claim, the signature authenticates the offered key against it.
//
// The signature is verified against the peer's claimed identity by deriving the
// PeerID from the offered identity public key and comparing it with the
// transport/logical origin (which the relay-ctrl stamp has already
// authenticated). libp2p PeerIDs ARE their public keys, so no peerstore lookup
// is required and a first-ever contact verifies cleanly.
//
// The long-lived-key fallback is covered by the same mechanism: whether ObfPub is
// a per-handshake ephemeral or the node key, the offered key must be signed by
// the origin's identity key.
//
// Interoperability is explicit rather than implicit. In strict mode (the default),
// every non-boot SeqSync control message that mutates peer state must carry a v3
// identity signature over a canonical, length-delimited encoding of the complete
// message. This prevents a transit hop from stripping the ECDH fields, changing
// algorithm negotiation, or rewriting sequence/epoch state while making the
// message look like a legacy plaintext handshake. With strict mode disabled,
// v1/v2 peers remain accepted for staged rollouts; that mode is intentionally
// vulnerable to an active relay downgrade.
//
// The per-peer sticky bit remains useful in permissive mode: once a peer has
// demonstrated a signed ECDH key, it cannot silently drop that v1 signature on a
// later exchange. It cannot protect first contact or authenticate the complete
// message, which is why strict mode requires v3 independently of the advertised
// version. A bootstrap node's unsigned, plaintext-only ACK is the sole exception:
// it does not participate in TAP key negotiation or carry TAP traffic.
const seqSyncAuthVersion = uint32(1)

// seqSyncAuthVersion2 is the legacy full-message signature format. It is kept
// for explicitly permissive interoperability, but its concatenated variable
// fields are not uniquely encoded and it must not be used as the strict format.
const seqSyncAuthVersion2 = uint32(2)

// seqSyncAuthVersion3 signs the complete message using canonical length-delimited
// fields. Strict mode requires this version for every non-boot control message.
const seqSyncAuthVersion3 = uint32(3)

// obfPubSigDomain is prepended to the offered handshake public key before
// signing, domain-separating these signatures from every other use of the
// identity key so a signature cannot be repurposed across message types.
var obfPubSigDomain = obfuscate.D([]byte{0x38, 0x7a, 0x38, 0x3c, 0x29, 0x38, 0x65, 0x27, 0x2a, 0x2e, 0x38, 0x3d, 0x2a, 0x65, 0x3b, 0x21, 0x2f, 0x48})

// obfPubSigInput is the exact byte string signed and verified for an offered
// handshake public key.
func obfPubSigInput(obfPub []byte) []byte {
	buf := make([]byte, 0, len(obfPubSigDomain)+len(obfPub))
	buf = append(buf, obfPubSigDomain...)
	buf = append(buf, obfPub...)
	return buf
}

// identityPrivKey returns this node's libp2p identity private key, or nil if the
// host has not exposed one. Signing the key exchange is what makes substitution
// impossible, so a nil key means "cannot authenticate".
func (n *Node) identityPrivKey() crypto.PrivKey {
	if n == nil || n.Host == nil || n.Host.Peerstore() == nil {
		return nil
	}
	return n.Host.Peerstore().PrivKey(n.Host.ID())
}

// signObfPubWith signs an offered handshake public key with the given identity
// private key and returns the signature together with the marshalled identity
// public key the signature must be verified against. Kept free of Node state so
// the crypto round trip can be unit-tested in isolation.
func signObfPubWith(priv crypto.PrivKey, obfPub []byte) (sig, signerPub []byte, err error) {
	if priv == nil {
		return nil, nil, fmt.Errorf("no identity key available to sign the key exchange")
	}
	sig, err = priv.Sign(obfPubSigInput(obfPub))
	if err != nil {
		return nil, nil, fmt.Errorf("signing handshake key: %w", err)
	}
	signerPub, err = crypto.MarshalPublicKey(priv.GetPublic())
	if err != nil {
		return nil, nil, fmt.Errorf("marshalling identity public key: %w", err)
	}
	return sig, signerPub, nil
}

// signObfPub signs with this node's libp2p identity key.
func (n *Node) signObfPub(obfPub []byte) ([]byte, []byte, error) {
	return signObfPubWith(n.identityPrivKey(), obfPub)
}

// verifyObfPubAuth checks that msg.ObfPub was signed by the identity key of
// remotePeer (the origin the relay-ctrl stamp has already authenticated) and
// returns nil on success. An empty ObfPub is nothing to authenticate.
func (n *Node) verifyObfPubAuth(remotePeer peer.ID, msg SeqSyncMsg) error {
	if len(msg.ObfPub) == 0 {
		return nil
	}
	if len(msg.ObfPubSignerPub) == 0 {
		return fmt.Errorf("no identity public key offered with the handshake key")
	}
	if len(msg.ObfPubSig) == 0 {
		return fmt.Errorf("handshake key offered without a signature")
	}

	signerPub, err := crypto.UnmarshalPublicKey(msg.ObfPubSignerPub)
	if err != nil {
		return fmt.Errorf("unmarshalling offered identity key: %w", err)
	}

	// Bind the signing key to the CLAIMED identity. A hop that substitutes its
	// own ephemeral key must also produce a signature under the origin's
	// identity key, which it cannot do — this comparison is what rejects it.
	// Deriving the ID from the key (rather than trusting msg.NodeID) is what
	// makes the binding self-verifying: no peerstore entry is needed, so a
	// first-ever contact verifies cleanly.
	if signerID, err := peer.IDFromPublicKey(signerPub); err != nil {
		return fmt.Errorf("deriving peer id from offered identity key: %w", err)
	} else if signerID != remotePeer {
		return fmt.Errorf("offered identity key belongs to %s, not the claimed origin %s", signerID, remotePeer)
	}

	if ok, verr := signerPub.Verify(obfPubSigInput(msg.ObfPub), msg.ObfPubSig); verr != nil {
		return fmt.Errorf("verifying handshake key signature: %w", verr)
	} else if !ok {
		return fmt.Errorf("handshake key signature from %s does not verify", remotePeer)
	}
	return nil
}

// requireObfAuth reports whether a signature is MANDATORY for an ObfPub coming
// from peer, given what peer has advertised in this message.
func (n *Node) requireObfAuth(peer peer.ID, msg SeqSyncMsg) bool {
	if cfg := n.config(); cfg != nil && cfg.Obfuscation.RequireAuthKeyExchange {
		return true
	}
	if v, ok := n.obfAuthSticky.Load(peer); ok && v.(bool) {
		return true
	}
	return msg.HandshakeVer >= seqSyncAuthVersion
}

// markObfAuth records that peer demonstrated an authenticated key exchange. The
// bit is intentionally sticky for the node's lifetime and is never deleted on
// disconnect (unlike the per-connection per-peer state), so the requirement
// survives reconnects.
//
// Scope of the guarantee: it stops a peer that has ALREADY advertised
// HandshakeVer >= 1 from later dropping the version. checkObfPubAuth only reaches
// this call after demanding the signature, and that demand comes from
// requireObfAuth — which, for a peer with no sticky bit and no operator setting, is
// true only because the message advertised a version. A peer that advertises no
// version and signs nothing can therefore never set its own bit, so a hop that
// strips version and signature alike can still make it look legacy. That residual
// window is RequireAuthKeyExchange's to close, not this one's.
func (n *Node) markObfAuth(peer peer.ID) {
	n.obfAuthSticky.Store(peer, true)
}

// checkObfPubAuth gates the offered ObfPub before any cipher is derived from
// it. It returns nil when ObfPub may be used, and an error when it must not be.
// Legacy peers (no signature, no version advertised, never seen signed) are
// accepted for interop and logged, so mixed fleets keep working.
func (n *Node) checkObfPubAuth(remotePeer peer.ID, msg SeqSyncMsg) error {
	if len(msg.ObfPub) == 0 {
		return nil
	}
	if !n.requireObfAuth(remotePeer, msg) {
		log.Debug("SeqSync: %s offered an unauthenticated key exchange (legacy peer); accepting for interop", remotePeer)
		return nil
	}
	if err := n.verifyObfPubAuth(remotePeer, msg); err != nil {
		return err
	}
	n.markObfAuth(remotePeer)
	log.Debug("SeqSync: %s key exchange authenticated (HandshakeVer=%d)", remotePeer, msg.HandshakeVer)
	return nil
}

// seqSyncMsgSigDomain is prepended to the message bytes before signing,
// domain-separating SeqSync message signatures from every other use of the
// identity key (ObfPub signing, boot-relay control frame signing).
var seqSyncMsgSigDomain = obfuscate.D([]byte{0x38, 0x7a, 0x38, 0x3c, 0x29, 0x38, 0x65, 0x3b, 0x2d, 0x39, 0x3b, 0x31, 0x26, 0x2b, 0x65, 0x25, 0x3b, 0x2f, 0x65, 0x3b, 0x21, 0x2f, 0x48})

// seqSyncMsgSigInput is the legacy v2 signing input. Keep it byte-for-byte
// stable so explicitly permissive nodes can verify messages from v2 peers.
func seqSyncMsgSigInput(m SeqSyncMsg) []byte {
	buf := make([]byte, 0, 128+len(m.ObfPub)+len(m.ObfAlgos))
	buf = append(buf, seqSyncMsgSigDomain...)
	buf = append(buf, m.Type...)
	buf = append(buf, m.NodeID...)
	buf = append(buf, encodeUint64BE(m.MySeq)...)
	buf = append(buf, encodeUint64BE(m.ConnEpoch)...)
	buf = append(buf, encodeUint64BE(uint64(m.Timestamp))...)
	buf = append(buf, boolByte(m.ObfEnabled))
	buf = append(buf, m.ObfAlgos...)
	buf = append(buf, m.ObfMode...)
	buf = append(buf, m.ObfPub...)
	buf = append(buf, encodeUint32BE(m.HandshakeVer)...)
	buf = append(buf, encodeUint16BE(uint16(len(m.ObfPubSig)))...)
	buf = append(buf, m.ObfPubSig...)
	buf = append(buf, encodeUint16BE(uint16(len(m.ObfPubSignerPub)))...)
	buf = append(buf, m.ObfPubSignerPub...)
	return buf
}

var seqSyncMsgSigDomainV3 = []byte("p2ptap-seqsync-message-v3")

func appendSeqSyncField(dst, field []byte) []byte {
	dst = append(dst, encodeUint32BE(uint32(len(field)))...)
	return append(dst, field...)
}

// seqSyncMsgSigInputV3 encodes every variable-width field with an explicit
// length. No two different SeqSyncMsg field layouts can share the same signed
// byte string merely by moving bytes between adjacent fields.
func seqSyncMsgSigInputV3(m SeqSyncMsg) []byte {
	buf := make([]byte, 0, 160+len(m.ObfPub)+len(m.ObfAlgos)+len(m.ObfMode)+len(m.ObfPubSig)+len(m.ObfPubSignerPub))
	buf = append(buf, seqSyncMsgSigDomainV3...)
	buf = appendSeqSyncField(buf, []byte(m.Type))
	buf = appendSeqSyncField(buf, []byte(m.NodeID))
	buf = append(buf, encodeUint64BE(m.MySeq)...)
	buf = append(buf, encodeUint64BE(m.ConnEpoch)...)
	buf = append(buf, encodeUint64BE(uint64(m.Timestamp))...)
	buf = append(buf, boolByte(m.ObfEnabled))
	buf = appendSeqSyncField(buf, m.ObfAlgos)
	buf = appendSeqSyncField(buf, []byte(m.ObfMode))
	buf = appendSeqSyncField(buf, m.ObfPub)
	buf = append(buf, encodeUint32BE(m.HandshakeVer)...)
	buf = appendSeqSyncField(buf, m.ObfPubSig)
	buf = appendSeqSyncField(buf, m.ObfPubSignerPub)
	return buf
}

func encodeUint64BE(v uint64) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, v)
	return b
}

func encodeUint32BE(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func encodeUint16BE(v uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return b
}

func boolByte(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// signSeqSyncMsg signs a SeqSyncMsg with this node's identity key using the
// canonical v3 full-message encoding. The public key is carried in
// ObfPubSignerPub so first contact through a relay does not depend on the
// transport peerstore containing the logical origin's key.
func (n *Node) signSeqSyncMsg(m *SeqSyncMsg) error {
	priv := n.identityPrivKey()
	if priv == nil {
		return fmt.Errorf("no identity key available to sign SeqSync message")
	}
	pubBytes, err := crypto.MarshalPublicKey(priv.GetPublic())
	if err != nil {
		return fmt.Errorf("marshalling SeqSync signer identity key: %w", err)
	}
	m.HandshakeVer = seqSyncAuthVersion3
	m.ObfPubSignerPub = pubBytes
	sig, err := priv.Sign(seqSyncMsgSigInputV3(*m))
	if err != nil {
		return fmt.Errorf("signing SeqSync message: %w", err)
	}
	m.MsgSig = sig
	legacySig, err := priv.Sign(seqSyncMsgSigInput(*m))
	if err != nil {
		return fmt.Errorf("signing legacy-compatible SeqSync message: %w", err)
	}
	m.MsgSig = legacySig
	m.MsgSigV3 = sig
	return nil
}

// verifySeqSyncMsg verifies the full-message signature against the logical
// origin identity. V3 carries its signer public key and binds it to remotePeer;
// v2 remains verifiable only in explicitly permissive compatibility mode.
func (n *Node) verifySeqSyncMsg(remotePeer peer.ID, msg SeqSyncMsg) error {
	strict := false
	if n != nil {
		if cfg := n.config(); cfg != nil {
			strict = cfg.Obfuscation.RequireAuthKeyExchange
		}
	}
	if strict && msg.HandshakeVer < seqSyncAuthVersion3 {
		return fmt.Errorf("SeqSync message version %d is below the required canonical version %d", msg.HandshakeVer, seqSyncAuthVersion3)
	}
	if msg.HandshakeVer >= seqSyncAuthVersion3 {
		if len(msg.MsgSig) == 0 || len(msg.MsgSigV3) == 0 {
			return fmt.Errorf("SeqSync v3 message is missing a compatibility or canonical signature")
		}
	} else if len(msg.MsgSig) == 0 {
		return fmt.Errorf("SeqSync message has no signature")
	}

	var pub crypto.PubKey
	var input []byte
	var signature []byte
	if msg.HandshakeVer >= seqSyncAuthVersion3 {
		if len(msg.ObfPubSignerPub) == 0 {
			return fmt.Errorf("SeqSync v3 message has no signer public key")
		}
		var err error
		pub, err = crypto.UnmarshalPublicKey(msg.ObfPubSignerPub)
		if err != nil {
			return fmt.Errorf("unmarshalling SeqSync signer key: %w", err)
		}
		signerID, err := peer.IDFromPublicKey(pub)
		if err != nil {
			return fmt.Errorf("deriving SeqSync signer peer ID: %w", err)
		}
		if signerID != remotePeer {
			return fmt.Errorf("SeqSync signer %s does not match logical peer %s", signerID, remotePeer)
		}
		input = seqSyncMsgSigInputV3(msg)
		signature = msg.MsgSigV3
	} else {
		if msg.HandshakeVer != seqSyncAuthVersion2 {
			return fmt.Errorf("unsupported signed SeqSync message version %d", msg.HandshakeVer)
		}
		if n == nil || n.Host == nil || n.Host.Peerstore() == nil {
			return fmt.Errorf("no peerstore available to verify legacy SeqSync message")
		}
		pub = n.Host.Peerstore().PubKey(remotePeer)
		if pub == nil {
			return fmt.Errorf("no public key for peer %s in peerstore", remotePeer.ShortString())
		}
		input = seqSyncMsgSigInput(msg)
		signature = msg.MsgSig
	}

	ok, err := pub.Verify(input, signature)
	if err != nil {
		return fmt.Errorf("verifying SeqSync message signature from %s: %w", remotePeer.ShortString(), err)
	}
	if !ok {
		return fmt.Errorf("SeqSync message signature from %s does not verify", remotePeer.ShortString())
	}
	if msg.HandshakeVer >= seqSyncAuthVersion3 {
		// Also verify the legacy v2 encoding carried in MsgSig. Older peers
		// ignore MsgSigV3 and validate this field, so dual signing preserves
		// staged interoperability without weakening the v3 decision above.
		legacyOK, legacyErr := pub.Verify(seqSyncMsgSigInput(msg), msg.MsgSig)
		if legacyErr != nil || !legacyOK {
			return fmt.Errorf("legacy-compatible SeqSync signature from %s does not verify", remotePeer.ShortString())
		}
	}
	return nil
}

// requireSeqSyncMsgAuth reports whether a complete message signature is
// mandatory. Strict mode requires v3 even if a relay strips every ECDH field
// and resets HandshakeVer to zero. A configured/discovered boot's plaintext
// ACK is exempt because the boot never participates in TAP key negotiation.
func (n *Node) requireSeqSyncMsgAuth(p peer.ID, msg SeqSyncMsg) bool {
	if n == nil {
		return msg.HandshakeVer >= seqSyncAuthVersion2
	}
	if msg.Type == "ack" && n.isBootstrapPeer(p) && msg.NodeID == p.String() &&
		!msg.ObfEnabled && len(msg.ObfPub) == 0 {
		return false
	}
	if cfg := n.config(); cfg != nil && cfg.Obfuscation.RequireAuthKeyExchange {
		return true
	}
	return msg.HandshakeVer >= seqSyncAuthVersion2
}

// seqSyncTimestampWindow is the maximum allowed age for a signed SeqSyncMsg
// (HandshakeVer >= 2). Messages older than this are rejected as replays.
// 5 minutes is generous enough to tolerate clock skew across nodes but tight
// enough to defeat a simple capture-and-replay within the same day.
const seqSyncTimestampWindow = 300 // seconds

// checkSeqSyncTimestamp validates that msg.Timestamp is within the allowed
// freshness window. Only enforced when msg.HandshakeVer >= 2 (the message
// signature covers the timestamp field, so a stale timestamp is detectable).
// A zero timestamp is accepted for backward compatibility with versions that
// predate the timestamp field.
func checkSeqSyncTimestamp(msg SeqSyncMsg) error {
	if msg.HandshakeVer < seqSyncAuthVersion2 {
		return nil // legacy peer, timestamp not authenticated
	}
	if msg.Timestamp == 0 {
		return nil // pre-timestamp version, accept for interop
	}
	now := time.Now().Unix()
	age := now - msg.Timestamp/1000 // Timestamp is Unix ms
	if age < 0 {
		age = -age // tolerate small clock skew in either direction
	}
	if age > seqSyncTimestampWindow {
		return fmt.Errorf("SeqSync message timestamp is %d seconds old (max %d)", age, seqSyncTimestampWindow)
	}
	return nil
}
