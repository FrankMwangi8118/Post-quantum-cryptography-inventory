package tls

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
)

// TLS versions, by their number on the wire.
const (
	ssl30 = 0x0300
	tls10 = 0x0301
	tls11 = 0x0302
	tls12 = 0x0303
	tls13 = 0x0304
)

// hello describes a ClientHello. These are sent by hand because crypto/tls
// won't offer a group without a key share, or anything it considers obsolete.
type hello struct {
	version uint16 // the only version offered
	suites  []uint16
	groups  []uint16
	server  string // for SNI; empty for an IP address
}

var (
	tls13Suites = []uint16{0x1301, 0x1302, 0x1303}

	// Everything a TLS 1.0 to 1.3 server might sign with, ML-DSA included: a
	// server that finds nothing it can use refuses, which would look like it
	// doesn't support the group.
	signatureSchemes = []uint16{
		0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0809, 0x080a, 0x080b,
		0x0904, 0x0905, 0x0906, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201, 0x0202,
	}
)

// marshal returns the hello as one TLS record.
func (h hello) marshal() []byte {
	body := binary.BigEndian.AppendUint16(nil, min(h.version, tls12))
	random := make([]byte, 64)
	_, _ = rand.Read(random) // never fails
	body = append(body, random[:32]...)
	if h.version == tls13 {
		body = append(body, 32) // a session ID, as browsers send for old middleboxes
		body = append(body, random[32:]...)
	} else {
		body = append(body, 0)
	}
	body = append(body, vector16(list(h.suites))...)
	body = append(body, 1, 0) // no compression

	if h.version > ssl30 { // which has no extensions
		var ext []byte
		add := func(id uint16, data []byte) {
			ext = binary.BigEndian.AppendUint16(ext, id)
			ext = append(ext, vector16(data)...)
		}
		if h.server != "" {
			add(0, vector16(append([]byte{0}, vector16([]byte(h.server))...)))
		}
		add(10, vector16(list(h.groups)))
		add(11, []byte{1, 0}) // uncompressed points
		if h.version >= tls12 {
			add(13, vector16(list(signatureSchemes)))
		}
		if h.version == tls13 {
			add(43, []byte{2, tls13 >> 8, tls13 & 0xff})
			add(51, vector16(nil)) // no key share: the server has to ask for one
		}
		body = append(body, vector16(ext)...)
	}

	message := append([]byte{1, 0}, vector16(body)...) // type, 24-bit length
	recordVersion := uint16(tls10)
	if h.version == ssl30 {
		recordVersion = ssl30
	}
	record := binary.BigEndian.AppendUint16([]byte{22}, recordVersion)
	return append(record, vector16(message)...)
}

func list(values []uint16) []byte {
	var b []byte
	for _, v := range values {
		b = binary.BigEndian.AppendUint16(b, v)
	}
	return b
}

func vector16(data []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...) // #nosec G115 -- hellos are small
}

// answer is what a server said to a hello.
type answer struct {
	refused bool   // it sent a fatal alert
	version uint16 // the version it chose
	suite   uint16
	retry   bool   // it was a HelloRetryRequest
	group   uint16 // the group it asked for in one
	dhBits  int    // size of its Diffie-Hellman prime, if it sent one
}

// helloRetryRandom marks a ServerHello as a HelloRetryRequest (RFC 8446, 4.1.3).
var helloRetryRandom = [32]byte{
	0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
	0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
}

const (
	recordAlert     = 21
	recordHandshake = 22

	messageServerHello = 2
	messageServerKey   = 12
	messageHelloDone   = 14

	// maxFlight is more than any server sends before waiting for the client.
	maxFlight = 256 << 10
)

// ask sends h and reads the server's answer. With wantDH it reads on to the
// server's Diffie-Hellman parameters.
func ask(conn net.Conn, h hello, wantDH bool) (answer, error) {
	if _, err := conn.Write(h.marshal()); err != nil {
		return answer{}, err
	}
	return readAnswer(conn, wantDH)
}

func readAnswer(r io.Reader, wantDH bool) (answer, error) {
	var a answer
	var flight []byte
	total, haveHello := 0, false
	for {
		var header [5]byte
		if _, err := io.ReadFull(r, header[:]); err != nil {
			if haveHello {
				return a, nil // the hello is what matters
			}
			return a, err
		}
		n := int(binary.BigEndian.Uint16(header[3:]))
		if header[1] != 3 || n > 18<<10 {
			return a, errors.New("the server doesn't speak TLS on this port")
		}
		if total += n; total > maxFlight {
			return a, errors.New("the server sent too much")
		}
		data := make([]byte, n)
		if _, err := io.ReadFull(r, data); err != nil {
			return a, err
		}
		switch header[0] {
		case recordAlert:
			if n == 2 && data[0] == 1 && data[1] != 0 {
				continue // a warning, such as "unrecognised name"
			}
			if haveHello {
				return a, nil
			}
			return answer{refused: true}, nil
		case recordHandshake:
			flight = append(flight, data...)
		default:
			return a, fmt.Errorf("unexpected record type %d", header[0])
		}

		for len(flight) >= 4 {
			size := int(flight[1])<<16 | int(flight[2])<<8 | int(flight[3])
			if len(flight) < 4+size {
				break
			}
			kind, body := flight[0], flight[4:4+size]
			flight = flight[4+size:]
			switch kind {
			case messageServerHello:
				if err := a.serverHello(body); err != nil {
					return a, err
				}
				haveHello = true
				if !wantDH || a.version == tls13 {
					return a, nil
				}
			case messageServerKey:
				a.dhBits = dhPrimeBits(body)
				return a, nil
			case messageHelloDone:
				return a, nil
			}
		}
	}
}

// reader takes fields off the front of a message.
type reader struct {
	data []byte
	bad  bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n > len(r.data) {
		r.bad = true
		return make([]byte, min(n, 64))
	}
	b := r.data[:n]
	r.data = r.data[n:]
	return b
}

func (r *reader) uint8() int     { return int(r.take(1)[0]) }
func (r *reader) uint16() uint16 { return binary.BigEndian.Uint16(r.take(2)) }

func (a *answer) serverHello(body []byte) error {
	r := &reader{data: body}
	a.version = r.uint16()
	a.retry = [32]byte(r.take(32)) == helloRetryRandom
	r.take(r.uint8()) // session ID
	a.suite = r.uint16()
	r.take(1) // compression
	if !r.bad && len(r.data) >= 2 {
		ext := &reader{data: r.take(int(r.uint16()))}
		for !ext.bad && len(ext.data) > 0 {
			id := ext.uint16()
			value := ext.take(int(ext.uint16()))
			switch {
			case id == 43 && len(value) == 2:
				a.version = binary.BigEndian.Uint16(value)
			case id == 51 && len(value) >= 2:
				a.group = binary.BigEndian.Uint16(value)
			}
		}
		r.bad = r.bad || ext.bad
	}
	if r.bad {
		return errors.New("malformed ServerHello")
	}
	return nil
}

// dhPrimeBits reads the size of the prime that starts a DHE ServerKeyExchange.
func dhPrimeBits(body []byte) int {
	r := &reader{data: body}
	p := r.take(int(r.uint16()))
	if r.bad {
		return 0
	}
	for i, b := range p {
		if b != 0 {
			return (len(p)-i-1)*8 + bits.Len8(b)
		}
	}
	return 0
}
