// Package mux defines the multiplexed stream frame format shared between
// the node and the boot server. Two channels are defined:
//
//   - Control: /p2ptap/ctrl/1.0.0 — multiplexes SeqSync, LSA, Meta, Echo,
//     TapProbeAck, and RelayCtrl onto one stream per peer.
//     Frame: [4B BE frameLen][1B tag][1B dir][4B BE reqID][payload]
//
//   - Data: /p2ptap/data/1.0.0 — multiplexes VTP and Relay onto one
//     stream per peer.
//     Frame: [4B BE frameLen][1B kind][payload]
package mux

import (
	"encoding/binary"
	"fmt"
	"io"

	"github.com/libp2p/go-libp2p/core/protocol"
)

// Control-channel protocol ID.
const ControlProtocolID protocol.ID = "/p2ptap/ctrl/1.0.0"

// Data-channel protocol ID.
const DataProtocolID protocol.ID = "/p2ptap/data/1.0.0"

// Control-channel proto tags (1 byte each).
const (
	TagSeqSync     uint8 = 0x01
	TagLSA         uint8 = 0x02
	TagMeta        uint8 = 0x03
	TagEcho        uint8 = 0x04
	TagTapProbeAck uint8 = 0x05
	TagRelayCtrl   uint8 = 0x06
)

// Data-channel kind tags (1 byte each).
const (
	KindVTP       uint8 = 0x00
	KindRelay     uint8 = 0x01
	KindBootRelay uint8 = 0x02
)

// Direction bytes for the control channel.
const (
	DirRequest   uint8 = 0x00
	DirResponse  uint8 = 0x01
	DirBroadcast uint8 = 0x02
)

// HeaderLen is the control-channel frame header size (excluding payload).
const HeaderLen = 10 // 4B frameLen + 1B tag + 1B dir + 4B reqID

// DataHeaderLen is the data-channel frame header size (excluding payload).
const DataHeaderLen = 5 // 4B frameLen + 1B kind

// MaxPayloadLen bounds the payload of a control-channel mux frame. It matches
// the node's per-frame limit (framing.maxFrameLen, 1 MiB). ReadFrameGrow
// enforces this protocol ceiling independently of its reusable scratch-buffer
// size and allocates a temporary frame buffer only when needed.
const MaxPayloadLen = 1 << 20

// MaxDataFramePayload bounds a data-channel payload to what a peer's reader
// can accept. The receiver sizes its read buffer to MaxDataFramePayload +
// DataHeaderLen (pkg/node/mux_engine.go) because every data kind carries an
// obfuscate/relay/boot-relay envelope, all capped at ~65670 bytes — far below
// the control channel's 1 MiB, whose LSA snapshots genuinely need it. A payload
// in (MaxDataFramePayload, MaxPayloadLen] would pass the writer, be refused by
// the peer's reader one RTT later, and reset the stream with no local error.
//
// This must stay equal to node.maxBootRelayEnvelope; the two describe the same
// envelope ceiling from either side of the link.
const MaxDataFramePayload = 66000

// WriteFrame writes a control-channel mux frame to w.
// Format: [4B BE frameLen][1B tag][1B dir][4B BE reqID][payload]
func WriteFrame(w io.Writer, tag uint8, dir uint8, reqID uint32, payload []byte) (int, error) {
	if len(payload) > MaxPayloadLen {
		return 0, fmt.Errorf("mux: payload too large: %d > %d", len(payload), MaxPayloadLen)
	}
	frameLen := HeaderLen - 4 + len(payload)
	buf := make([]byte, 4+frameLen)
	binary.BigEndian.PutUint32(buf[:4], uint32(frameLen))
	buf[4] = tag
	buf[5] = dir
	binary.BigEndian.PutUint32(buf[6:10], reqID)
	copy(buf[10:], payload)
	return writeAll(w, buf)
}

// writeAll completes a partial write. Both frame writers take a bare io.Writer,
// so a writer that returns n < len(buf), nil would silently emit a truncated
// frame and permanently desync that stream — the desync only surfaces one RTT
// later as a peer-side stream reset with no local error. pkg/node/framing.go
// already handles the same hazard for its own framing.
func writeAll(w io.Writer, data []byte) (int, error) {
	written := 0
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			// Return immediately: a writer may return bytes written alongside an
			// error, and advancing past them would drop the error and emit a
			// truncated frame — exactly the desync this helper exists to stop.
			return written + n, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
		written += n
		data = data[n:]
	}
	return written, nil
}

// ReadFrame reads a control-channel mux frame from r into the supplied
// frame-sized buffer. Frames larger than the supplied buffer are rejected.
func ReadFrame(r io.Reader, buf []byte) (tag uint8, dir uint8, reqID uint32, payload []byte, err error) {
	if len(buf) < 4 {
		return 0, 0, 0, nil, fmt.Errorf("mux: read buffer too small: %d < 4", len(buf))
	}
	return readFrame(r, buf[4:], uint32(len(buf)-4), false)
}

// ReadFrameGrow reads a control-channel mux frame using a reusable scratch
// buffer. Frames larger than its capacity get a one-shot allocation up to
// MaxPayloadLen; the caller's scratch buffer is never grown or replaced. This
// keeps large-frame support without making long-lived streams retain jumbo
// buffers. The returned payload aliases either scratch or that temporary
// allocation and must be consumed or copied before the next read.
func ReadFrameGrow(r io.Reader, scratch []byte) (tag uint8, dir uint8, reqID uint32, payload []byte, err error) {
	const maxFrameLen = MaxPayloadLen + HeaderLen - 4
	return readFrame(r, scratch, maxFrameLen, true)
}

func readFrame(r io.Reader, scratch []byte, maxFrameLen uint32, grow bool) (tag uint8, dir uint8, reqID uint32, payload []byte, err error) {
	var lenBuf [4]byte
	if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
		return 0, 0, 0, nil, err
	}
	frameLen := binary.BigEndian.Uint32(lenBuf[:])
	if frameLen < HeaderLen-4 || frameLen > maxFrameLen {
		return 0, 0, 0, nil, fmt.Errorf("mux: invalid frame length %d", frameLen)
	}
	if uint64(len(scratch)) < uint64(frameLen) && !grow {
		return 0, 0, 0, nil, fmt.Errorf("mux: invalid frame length %d (buffer capacity %d)", frameLen, len(scratch))
	}

	frame := scratch
	if uint64(cap(frame)) < uint64(frameLen) {
		frame = make([]byte, int(frameLen))
	} else {
		frame = frame[:int(frameLen)]
	}
	if _, err := io.ReadFull(r, frame); err != nil {
		return 0, 0, 0, nil, err
	}
	tag = frame[0]
	dir = frame[1]
	reqID = binary.BigEndian.Uint32(frame[2:6])
	payload = frame[6:]
	return
}

// WriteDataFrame writes a data-channel mux frame to w.
// Format: [4B BE frameLen][1B kind][payload]
func WriteDataFrame(w io.Writer, kind uint8, payload []byte) (int, error) {
	if len(payload) > MaxDataFramePayload {
		return 0, fmt.Errorf("mux: data payload too large: %d > %d", len(payload), MaxDataFramePayload)
	}
	frameLen := 1 + len(payload)
	buf := make([]byte, 4+frameLen)
	binary.BigEndian.PutUint32(buf[:4], uint32(frameLen))
	buf[4] = kind
	copy(buf[5:], payload)
	return writeAll(w, buf)
}

// ReadDataFrame reads a data-channel mux frame from r.
func ReadDataFrame(r io.Reader, buf []byte) (kind uint8, payload []byte, err error) {
	if _, err := io.ReadFull(r, buf[:4]); err != nil {
		return 0, nil, err
	}
	frameLen := binary.BigEndian.Uint32(buf[:4])
	if frameLen < 1 || frameLen > uint32(len(buf)-4) {
		return 0, nil, fmt.Errorf("mux: invalid data frame length %d", frameLen)
	}
	if _, err := io.ReadFull(r, buf[4:4+frameLen]); err != nil {
		return 0, nil, err
	}
	kind = buf[4]
	payload = buf[5 : 4+frameLen]
	return
}
