package ntlm

import (
	"encoding/binary"
	"testing"
)

// securityBuffer returns a message of size bytes with a security buffer
// header (Len, MaxLen, Offset) at start.
func securityBuffer(size, start int, length uint16, offset uint32) []byte {
	b := make([]byte, size)
	binary.LittleEndian.PutUint16(b[start:], length)
	binary.LittleEndian.PutUint16(b[start+2:], length)
	binary.LittleEndian.PutUint32(b[start+4:], offset)
	return b
}

func TestReadPayloadStructBounds(t *testing.T) {
	cases := []struct {
		name   string
		size   int
		length uint16
		offset uint32
		ok     bool
	}{
		{"inside", 32, 4, 8, true},
		{"ends at message end", 32, 4, 28, true},
		{"past message end", 32, 4, 29, false},
		{"offset past message end", 32, 1, 1000, false},
		{"offset plus length wraps 32 bits", 32, 2, 0xFFFFFFFF, false},
		{"maximum offset and length", 32, 0xFFFF, 0xFFFFFFFF, false},
		{"empty buffer with any offset", 32, 0, 0xFFFFFFFF, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := securityBuffer(c.size, 0, c.length, c.offset)
			p, err := ReadBytePayload(0, b)
			if !c.ok {
				if err == nil {
					t.Fatalf("got payload of %d bytes, want error", len(p.Payload))
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(p.Payload) != int(c.length) {
				t.Fatalf("payload is %d bytes, want %d", len(p.Payload), c.length)
			}
		})
	}
}

// Every security buffer of an AUTHENTICATE message is read with
// ReadPayloadStruct. A buffer whose Offset+Len wraps around 32 bits must be
// rejected, not sliced.
func TestParseAuthenticateMessageWrappingOffset(t *testing.T) {
	for _, start := range []int{12, 20, 28, 36, 44, 52} {
		b := securityBuffer(96, start, 2, 0xFFFFFFFF)
		copy(b, "NTLMSSP\x00")
		binary.LittleEndian.PutUint32(b[8:], 3)
		for _, version := range []int{1, 2} {
			if _, err := ParseAuthenticateMessage(b, version); err == nil {
				t.Errorf("buffer at %d, NTLMv%d: got no error", start, version)
			}
		}
	}
}

// An NTLMv2 response of 45 to 47 bytes has room for the fixed fields but not
// for the 4 reserved bytes after the AvPairs.
func TestReadNtlmV2ResponseTooShort(t *testing.T) {
	for n := 45; n < 48; n++ {
		b := make([]byte, n)
		b[16], b[17] = 1, 1 // RespType, HiRespType
		if _, err := ReadNtlmV2Response(b); err == nil {
			t.Errorf("%d bytes: got no error", n)
		}
	}
}

// A NEGOTIATE message shorter than its 32-byte fixed part has no payload.
func TestParseNegotiateMessageShort(t *testing.T) {
	for n := 16; n < 32; n++ {
		b := make([]byte, n)
		copy(b, "NTLMSSP\x00")
		binary.LittleEndian.PutUint32(b[8:], 1)
		nm, err := ParseNegotiateMessage(b)
		if err != nil {
			t.Fatalf("%d bytes: %v", n, err)
		}
		if len(nm.Payload) != 0 {
			t.Errorf("%d bytes: payload is %d bytes, want 0", n, len(nm.Payload))
		}
	}
}

// An AUTHENTICATE message whose payload starts right after the Workstation
// field (offset 52) has no EncryptedRandomSessionKey field. The server must
// reject or accept it, not dereference the missing field.
func TestProcessAuthenticateMessageWithoutSessionKey(t *testing.T) {
	client := new(V2ClientSession)
	client.SetUserInfo("User", "Password", "Domain")
	s, err := CreateServerSession(Version2, ConnectionOrientedMode)
	if err != nil {
		t.Fatal(err)
	}
	s.SetUserInfo("User", "Password", "Domain")
	server := s.(*V2ServerSession)
	negotiate, _ := client.GenerateNegotiateMessage()
	server.ProcessNegotiateMessage(negotiate)
	challenge, _ := server.GenerateChallengeMessage()
	client.ProcessChallengeMessage(challenge)
	am, err := client.GenerateAuthenticateMessage()
	if err != nil {
		t.Fatal(err)
	}

	// Header with only the NT response and user name buffers, then their
	// payloads from offset 52.
	nt := am.NtChallengeResponseFields.Payload
	user := am.UserName.Payload
	b := make([]byte, 52)
	copy(b, "NTLMSSP\x00")
	binary.LittleEndian.PutUint32(b[8:], 3)
	setBuffer := func(field, length, offset int) {
		binary.LittleEndian.PutUint16(b[field:], uint16(length))
		binary.LittleEndian.PutUint16(b[field+2:], uint16(length))
		binary.LittleEndian.PutUint32(b[field+4:], uint32(offset))
	}
	setBuffer(20, len(nt), 52)
	setBuffer(36, len(user), 52+len(nt))
	b = append(b, nt...)
	b = append(b, user...)

	parsed, err := ParseAuthenticateMessage(b, 2)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if parsed.EncryptedRandomSessionKey != nil {
		t.Fatal("parsed a session key field, want none")
	}
	server.ProcessAuthenticateMessage(parsed)
}
