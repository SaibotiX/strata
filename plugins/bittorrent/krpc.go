package bittorrent

import (
	"hash/crc32"
	"net/netip"
	"strconv"
)

// The nodes of BitTorrent's DHT ask one another in bencoded dictionaries, one packet for a
// question and one for its answer (BEP 5, "KRPC Protocol": "A single query packet is sent
// out and a single packet is sent in response. There is no retry."). strata sends three
// questions and nothing else, each as a read-only node (BEP 43: "In each outgoing query
// message the read-only DHT node places a 'ro' key in the top-level message dictionary and
// sets its value to 1"), which other nodes are asked to leave out of their tables:
//
//	ping       d1:ad2:id20:<id>e1:q4:ping2:roi1e1:t2:<t>1:y1:qe
//	find_node  d1:ad2:id20:<id>6:target20:<id>e1:q9:find_node2:roi1e1:t2:<t>1:y1:qe
//	get_peers  d1:ad2:id20:<id>9:info_hash20:<infohash>6:scrapei1ee1:q9:get_peers2:roi1e1:t2:<t>1:y1:qe
//
// No "v": that key names a program by two letters of BEP 20's list, on which strata is
// not, and BEP 5 says of it that "clients should not assume its
// presence". No announce_peer, ever: it would list the user among the peers of a torrent.
//
// An answer is "y" "r" with a dictionary "r": the node's "id", "nodes" nearer to what was
// asked for (26 bytes each: an id and an IPv4 address with its port), "values" (the peers
// that announced, 6 bytes each), and to a question with "scrape" the Bloom filters "BFsd"
// and "BFpe" of BEP 33 (bloom.go). Or it is "y" "e" with a list of a number and words.

// nodeID is the id of a node: 160 bits from the space infohashes come from (BEP 5).
type nodeID [20]byte

// dhtNode is one node as a list names it.
type dhtNode struct {
	id   nodeID
	addr netip.AddrPort
}

const (
	// nodesRead is the most nodes read of one answer. BEP 5 has a node answer with "the K
	// (8) closest good nodes"; some nodes send sixteen, so twice that is read.
	nodesRead = 16
	// valuesRead is the most peers read of one answer: 2048 bytes of compact addresses,
	// which are 341 addresses.
	valuesRead = 341
	nodeLength = 26
	peerLength = 6
)

// query writes one question. tid is what the node echoes: two bytes, which BEP 5 calls
// typical ("typically 2 characters are enough"). args are the entries of "a" behind "id",
// in the order bencoding asks for.
func query(id nodeID, tid uint16, method, args string) []byte {
	p := make([]byte, 0, 128)
	p = append(p, "d1:ad2:id20:"...)
	p = append(p, id[:]...)
	p = append(p, args...)
	p = append(p, "e1:q"...)
	p = append(p, strconv.Itoa(len(method))...)
	p = append(p, ':')
	p = append(p, method...)
	p = append(p, "2:roi1e1:t2:"...)
	p = append(p, byte(tid>>8), byte(tid))
	return append(p, "1:y1:qe"...)
}

func pingQuery(id nodeID, tid uint16) []byte { return query(id, tid, "ping", "") }

func findNodeQuery(id nodeID, tid uint16, target nodeID) []byte {
	return query(id, tid, "find_node", "6:target20:"+string(target[:]))
}

// getPeersQuery asks who announced a torrent. With scrape a node that implements BEP 33
// answers with its two Bloom filters in place of the peers' addresses.
func getPeersQuery(id nodeID, tid uint16, hash infohash, scrape bool) []byte {
	args := "9:info_hash20:" + string(hash[:])
	if scrape {
		args += "6:scrapei1e"
	}
	return query(id, tid, "get_peers", args)
}

// packet is what was read of one packet that came back.
type packet struct {
	tid  uint16
	kind byte // 'r' an answer, 'e' an error, anything else is neither
	// Of an answer:
	id     nodeID
	nodes  []dhtNode
	peers  []netip.AddrPort
	seeds  *bloom // BFsd
	others *bloom // BFpe
	// Of an error:
	code int64
	said string
}

// readPacket reads a packet from a stranger. ok is false for what is no message of the
// DHT that echoes a transaction id of two bytes: nothing strata asked can have such an
// answer. Every length is held against what is there, and every list is bounded.
func readPacket(data []byte) (p packet, ok bool) {
	// What stands behind the dictionary is not looked at.
	v, _, err := decodeValue(data, maxDepth)
	tid := v.dict["t"].text
	if err != nil || v.kind != 'd' || len(tid) != 2 || len(v.dict["y"].text) != 1 {
		return packet{}, false
	}
	p.tid, p.kind = uint16(tid[0])<<8|uint16(tid[1]), v.dict["y"].text[0]
	switch p.kind {
	case 'e':
		if e := v.dict["e"].list; len(e) >= 2 {
			p.code, p.said = e[0].num, tidy(e[1].text, 80)
		}
	case 'r':
		r := v.dict["r"].dict
		if len(r["id"].text) != len(p.id) {
			// An answer without the id of who answers is none (BEP 5: "All responses have
			// an "id" key").
			return packet{}, false
		}
		copy(p.id[:], r["id"].text)
		nodes := r["nodes"].text
		for i := 0; i+nodeLength <= len(nodes) && len(p.nodes) < nodesRead; i += nodeLength {
			var n dhtNode
			copy(n.id[:], nodes[i:])
			if n.addr = compact(nodes[i+len(n.id) : i+nodeLength]); n.addr.IsValid() {
				p.nodes = append(p.nodes, n)
			}
		}
		for _, peer := range r["values"].list {
			if len(p.peers) == valuesRead {
				break
			}
			if len(peer.text) != peerLength {
				continue // an IPv6 peer has 18 bytes: the two DHTs are apart (BEP 32)
			}
			if addr := compact(peer.text); addr.IsValid() {
				p.peers = append(p.peers, addr)
			}
		}
		p.seeds, p.others = readBloom(r["BFsd"].text), readBloom(r["BFpe"].text)
	}
	return p, true
}

// compact reads "Compact IP-address/port info" (BEP 5): four bytes of an IPv4 address and
// two of a port, in network order. A port of 0 is nobody's.
func compact(six string) netip.AddrPort {
	port := uint16(six[4])<<8 | uint16(six[5])
	if port == 0 {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(netip.AddrFrom4([4]byte{six[0], six[1], six[2], six[3]}), port)
}

var castagnoli = crc32.MakeTable(crc32.Castagnoli)

// idFits says whether a node's id is one its address allows (BEP 42): the first 21 bits of
// the id are those of the CRC32C of the address, masked, with three bits of the id's last
// byte ("The first (most significant) 21 bits of the node ID used in the DHT MUST match
// the first 21 bits of the resulting hash"). One address has eight such beginnings, so
// whoever wants to stand near a torrent of their choosing needs many addresses, where
// without the rule one computer can claim any id. A walk counts on such nodes alone
// (dht.go).
func idFits(id nodeID, addr netip.Addr) bool {
	if !addr.Is4() {
		return false
	}
	ip := addr.As4()
	masked := [4]byte{ip[0]&0x03 | id[19]&0x07<<5, ip[1] & 0x0f, ip[2] & 0x3f, ip[3]}
	crc := crc32.Checksum(masked[:], castagnoli)
	return id[0] == byte(crc>>24) && id[1] == byte(crc>>16) && id[2]&0xf8 == byte(crc>>8)&0xf8
}
