package client

import (
	"net"
	"net/http"
	"net/netip"
)

// The open build's sessions: plain RFC 9484, no extension; the hooks the
// core calls do nothing.

type (
	// ConfigExt and DialerExt: nothing more from the server, nothing
	// more to dial with.
	ConfigExt    struct{}
	DialerExt    struct{}
	streamExtras struct{}
	quicExtras   struct{}
	request      struct{ headers [][2]string }
)

func (ConfigExt) clone() ConfigExt { return ConfigExt{} }

// refusedExt: 426 is a network that takes only clients with features
// this build does not have.
func refusedExt(status int, _ func(string) []string) error {
	if status == http.StatusUpgradeRequired {
		return featuresError{}
	}
	return nil
}

// featuresError is the refusal of a network that needs more of a client;
// it is ErrNotVPN.
type featuresError struct{}

func (featuresError) Error() string {
	return "the network needs a client with features this build does not have (status 426)"
}
func (featuresError) Is(target error) bool { return target == ErrNotVPN }
func answeredExt(error) bool               { return false }
func sensitiveExt(string) bool             { return false }

func (d *Dialer) requestExt(string, bool) request            { return request{} }
func (request) response(*configState, func(string) []string) {}
func (request) start(*streamSession, func(string) []string)  {}

func newStreamExtras() streamExtras { return streamExtras{} }

func (s *streamSession) finishExt(net.Conn)                           {}
func (s *streamSession) decodeExt([]byte, uint64, []byte) (int, bool) { return 0, false }
func (s *streamSession) capsuleExt(uint64, []byte) error              { return nil }
func (s *streamSession) writeExt([]byte) ([]byte, bool, error)        { return nil, false, nil }
func (s *streamSession) closeExt()                                    {}

func (quicExtras) closeExtLocked() {}
func (quicExtras) movedExtLocked() {}

func sessionSocket(pc net.PacketConn, _ netip.AddrPort) net.PacketConn { return pc }
func movedSocket(_, pc net.PacketConn) net.PacketConn                  { return pc }
