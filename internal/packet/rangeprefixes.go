package packet

import "net/netip"

// RangePrefixes returns the fewest prefixes covering exactly start..end.
func RangePrefixes(start, end netip.Addr) []netip.Prefix {
	if !start.IsValid() || !end.IsValid() || start.BitLen() != end.BitLen() || end.Less(start) {
		return nil
	}
	var out []netip.Prefix
	for {
		// the largest aligned prefix at start that ends at or before end
		var p netip.Prefix
		for bits := 0; bits <= start.BitLen(); bits++ {
			c := netip.PrefixFrom(start, bits)
			if c.Masked().Addr() == start && !end.Less(LastAddr(c)) {
				p = c
				break
			}
		}
		out = append(out, p)
		last := LastAddr(p)
		if last == end {
			return out
		}
		start = last.Next()
	}
}
