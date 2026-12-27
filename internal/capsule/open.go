package capsule

// connExt: the open build's sessions carry nothing but RFC 9484's
// capsules and datagrams.
type connExt struct{}

func (*connExt) capsule(uint64, []byte) (bool, error) { return false, nil }

func (*connExt) decode([]byte, uint64, []byte) (int, bool) { return 0, false }

func (c *Conn) writeExt([]byte, int) ([]byte, bool, error) { return nil, false, nil }
