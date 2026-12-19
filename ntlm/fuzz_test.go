package ntlm

import (
	"testing"
)

// The parsers read messages from the network before any authentication, so
// they must return an error on malformed input and never panic.

// addHandshakeSeeds adds the NEGOTIATE, CHALLENGE and AUTHENTICATE messages
// of an NTLMv2 handshake.
func addHandshakeSeeds(f *testing.F) {
	client := new(V2ClientSession)
	client.SetUserInfo("User", "Password", "Domain")
	s, err := CreateServerSession(Version2, ConnectionOrientedMode)
	if err != nil {
		f.Fatal(err)
	}
	s.SetUserInfo("User", "Password", "Domain")
	server := s.(*V2ServerSession)

	negotiate, err := client.GenerateNegotiateMessage()
	if err != nil {
		f.Fatal(err)
	}
	if err := server.ProcessNegotiateMessage(negotiate); err != nil {
		f.Fatal(err)
	}
	challenge, err := server.GenerateChallengeMessage()
	if err != nil {
		f.Fatal(err)
	}
	if err := client.ProcessChallengeMessage(challenge); err != nil {
		f.Fatal(err)
	}
	authenticate, err := client.GenerateAuthenticateMessage()
	if err != nil {
		f.Fatal(err)
	}

	f.Add(negotiate.Bytes())
	f.Add(challenge.Bytes())
	f.Add(authenticate.Bytes())
}

func FuzzParseAuthenticateMessage(f *testing.F) {
	addHandshakeSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, version := range []int{1, 2} {
			am, err := ParseAuthenticateMessage(b, version)
			if err == nil {
				_ = am.String()
			}
		}
	})
}

func FuzzParseNegotiateMessage(f *testing.F) {
	addHandshakeSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		ParseNegotiateMessage(b)
	})
}

func FuzzParseChallengeMessage(f *testing.F) {
	addHandshakeSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		if cm, err := ParseChallengeMessage(b); err == nil {
			_ = cm.String()
		}
	})
}

// A server answers an AUTHENTICATE message that parses, so processing it
// must not panic either.
func FuzzProcessAuthenticateMessage(f *testing.F) {
	addHandshakeSeeds(f)
	f.Fuzz(func(t *testing.T, b []byte) {
		am, err := ParseAuthenticateMessage(b, 2)
		if err != nil {
			return
		}
		s, err := CreateServerSession(Version2, ConnectionOrientedMode)
		if err != nil {
			t.Fatal(err)
		}
		s.SetUserInfo("User", "Password", "Domain")
		server := s.(*V2ServerSession)
		if err := server.ProcessNegotiateMessage(&NegotiateMessage{NegotiateFlags: 0xe2088297}); err != nil {
			t.Fatal(err)
		}
		if _, err := server.GenerateChallengeMessage(); err != nil {
			t.Fatal(err)
		}
		server.ProcessAuthenticateMessage(am)
	})
}
