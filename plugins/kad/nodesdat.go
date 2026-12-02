package kad

// nodes.dat, the file in which eMule and aMule keep the nodes they know, and which web
// sites offer to newcomers. Read as aMule reads it:
//
//	version 1: 0, 1, count, then 25 bytes a node
//	version 2: 0, 2, count, then 34 bytes a node: the 25, a key of 8 and one byte "verified"
//	version 3: 0, 3, edition, count; edition 1 is the bootstrap edition, 25 bytes a node,
//	           whose length must be exactly what the count says; any other edition has 34
//
// each number 32 bits, little-endian. Version 0 begins with its count, which is not 0,
// and is refused as aMule refuses it: it does not tell the Kad version of its nodes.

import (
	"errors"
	"fmt"
)

// maxList is the most bytes read of a nodes.dat: room for the thousand nodes a bootstrap
// edition holds at most, in the longer form.
const maxList = 64 << 10

// list is what a nodes.dat holds.
type list struct {
	version int
	// doors says the file is a bootstrap edition: its nodes are not kept as a table but
	// only sent bootstrap requests, so that the few nodes of a file many programs read are not asked by every one of them.
	doors bool
	// nodes are the entries a walk may write to; skipped counts the others: of Kad
	// version 1 or below, without a port, or at an address that is nobody's.
	nodes   []contact
	skipped int
}

// readList reads a nodes.dat. Every length is held against the bytes that are there.
func readList(data []byte) (list, error) {
	r := reader{b: data}
	if first := r.u32(); r.short {
		return list{}, errors.New("it is too short to be a nodes.dat")
	} else if first != 0 {
		return list{}, errors.New("it is a nodes.dat of version 0, or no nodes.dat: version 0 does not say which Kad its nodes speak and is not read")
	}
	l := list{version: int(min(r.u32(), 1<<16))}
	size := 34
	switch l.version {
	case 1:
		size = contactSize
	case 2:
	case 3:
		if r.u32() == 1 {
			l.doors, size = true, contactSize
		}
	default:
		if r.short {
			return list{}, errors.New("it is too short to be a nodes.dat")
		}
		return list{}, fmt.Errorf("it is a nodes.dat of version %d, which strata does not know", l.version)
	}
	count := int(min(r.u32(), 1<<24))
	switch {
	case r.short:
		return list{}, errors.New("it is too short to be a nodes.dat")
	case count*size > len(r.b), l.doors && count*size != len(r.b):
		return list{}, fmt.Errorf("it says it holds %d nodes and is not that long: the file is cut short or damaged", count)
	}
	for range count {
		c := r.contact()
		r.take(size - contactSize)
		if !c.usable() {
			l.skipped++
			continue
		}
		l.nodes = append(l.nodes, c)
	}
	return l, nil
}
