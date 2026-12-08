package engine

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
)

// Secret values an upstream echoes back are masked before the workspace
// reads them (docs/design/secrets.md, "Responses"): in a plain answer's body
// each becomes its placeholder; in a WebSocket stream it becomes asterisks of
// the same length, so frames keep their sizes. Both read a stream in pieces,
// so a value split across two reads (or two frames of one message) is still
// found: only a tail that could be the start of a value is held back, which
// for ordinary data is nothing, so streams are not delayed.

type maskPair struct{ value, with []byte }

func maskPairs(values map[string]string, sameLength bool) []maskPair {
	var out []maskPair
	for v, ph := range values {
		if v == "" {
			continue
		}
		with := []byte(ph)
		if sameLength {
			with = bytes.Repeat([]byte("*"), len(v))
		}
		out = append(out, maskPair{[]byte(v), with})
	}
	return out
}

// heldTail is how many bytes at the end of b could be the start of a value.
func heldTail(b []byte, pairs []maskPair) int {
	held := 0
	for _, p := range pairs {
		for k := min(len(p.value)-1, len(b)); k > held; k-- {
			if bytes.HasSuffix(b, p.value[:k]) {
				held = k
				break
			}
		}
	}
	return held
}

// maskCopy copies an answer's body to w with values replaced by their
// placeholders, flushing as it goes so event streams keep flowing.
func maskCopy(w io.Writer, r io.Reader, values map[string]string) error {
	pairs := maskPairs(values, false)
	flusher, _ := w.(http.Flusher)
	var pending []byte
	buf := make([]byte, 32<<10)
	for {
		n, err := r.Read(buf)
		if n > 0 {
			pending = append(pending, buf[:n]...)
			for _, p := range pairs {
				pending = bytes.ReplaceAll(pending, p.value, p.with)
			}
			ready := len(pending) - heldTail(pending, pairs)
			if ready > 0 {
				if _, werr := w.Write(pending[:ready]); werr != nil {
					return werr
				}
				pending = append(pending[:0], pending[ready:]...)
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
		if err == io.EOF {
			if len(pending) > 0 {
				if _, werr := w.Write(pending); werr != nil {
					return werr
				}
			}
			return nil
		}
		if err != nil {
			return err
		}
	}
}

var errWebSocketFrame = errors.New("websocket: a frame the proxy cannot check")

// maskWebSocket copies a server's WebSocket frames to w with values masked in
// data and control payloads. Compressed frames (the proxy asked for none) and
// masked ones (a server never masks) end the stream: the proxy passes on
// only what it could check.
func maskWebSocket(w io.Writer, r io.Reader, values map[string]string) error {
	m := &wsMasker{w: w, pairs: maskPairs(values, true)}
	br := bufio.NewReaderSize(r, 32<<10)
	buf := make([]byte, 32<<10)
	for {
		var head [14]byte
		if _, err := io.ReadFull(br, head[:2]); err != nil {
			if err == io.EOF {
				return m.flush()
			}
			return err
		}
		fin, op := head[0]&0x80 != 0, head[0]&0x0f
		if head[0]&0x70 != 0 || head[1]&0x80 != 0 {
			return errWebSocketFrame
		}
		hl, n := 2, uint64(head[1]&0x7f)
		switch n {
		case 126:
			if _, err := io.ReadFull(br, head[2:4]); err != nil {
				return err
			}
			hl, n = 4, uint64(binary.BigEndian.Uint16(head[2:4]))
		case 127:
			if _, err := io.ReadFull(br, head[2:10]); err != nil {
				return err
			}
			hl, n = 10, binary.BigEndian.Uint64(head[2:10])
		}
		if op >= 8 { // control: at most 125 bytes, and may come mid-message
			if n > 125 {
				return errWebSocketFrame
			}
			payload := make([]byte, n)
			if _, err := io.ReadFull(br, payload); err != nil {
				return err
			}
			for _, p := range m.pairs {
				payload = bytes.ReplaceAll(payload, p.value, p.with)
			}
			// queued behind any held bytes of the message it interrupts, so a
			// value split around it is still found, and order is kept
			m.add(append(append([]byte{}, head[:hl]...), payload...), false)
			if err := m.emit(); err != nil {
				return err
			}
			continue
		}
		m.add(append([]byte{}, head[:hl]...), false)
		for n > 0 {
			k, err := br.Read(buf[:min(uint64(len(buf)), n)])
			if k > 0 {
				n -= uint64(k)
				m.add(append([]byte{}, buf[:k]...), true)
				if err := m.emit(); err != nil {
					return err
				}
			}
			if err != nil {
				return err
			}
		}
		if fin { // the message is whole: nothing to hold for the next one
			if err := m.flush(); err != nil {
				return err
			}
		} else if err := m.emit(); err != nil {
			return err
		}
	}
}

// wsMasker queues frame headers and payload bytes in order; the payload bytes
// queued are checked as one run, so a value split across frames of one
// message is found, and written up to a tail that could start a value.
type wsMasker struct {
	w     io.Writer
	pairs []maskPair
	queue []wsSeg
}

type wsSeg struct {
	b       []byte
	payload bool
}

func (m *wsMasker) add(b []byte, payload bool) { m.queue = append(m.queue, wsSeg{b, payload}) }

func (m *wsMasker) emit() error { return m.write(false) }

func (m *wsMasker) flush() error { return m.write(true) }

func (m *wsMasker) write(all bool) error {
	var run []byte
	for _, s := range m.queue {
		if s.payload {
			run = append(run, s.b...)
		}
	}
	for _, p := range m.pairs {
		for i := 0; ; {
			j := bytes.Index(run[i:], p.value)
			if j < 0 {
				break
			}
			copy(run[i+j:], p.with)
			i += j + len(p.value)
		}
	}
	off := 0 // masked bytes back into their segments (same length)
	for _, s := range m.queue {
		if s.payload {
			off += copy(s.b, run[off:off+len(s.b)])
		}
	}
	keep := 0
	if !all {
		keep = heldTail(run, m.pairs)
	}
	ready := len(run) - keep // payload bytes that may go
	var out []byte
	rest := m.queue[:0:0]
	for i, s := range m.queue {
		if !s.payload { // every payload byte before it has gone: it may go too
			out = append(out, s.b...)
			continue
		}
		if len(s.b) <= ready {
			out = append(out, s.b...)
			ready -= len(s.b)
			continue
		}
		out = append(out, s.b[:ready]...)
		rest = append(rest, wsSeg{s.b[ready:], true})
		rest = append(rest, m.queue[i+1:]...)
		ready = 0
		break
	}
	m.queue = rest
	if len(out) == 0 {
		return nil
	}
	_, err := m.w.Write(out)
	return err
}
