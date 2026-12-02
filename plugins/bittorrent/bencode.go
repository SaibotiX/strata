package bittorrent

import (
	"errors"
	"strconv"
)

// Bencoding is how a tracker writes its answers, a node of the DHT its packets and a
// torrent its description (BEP 3, "bencoding"): integers i<n>e, byte strings
// <length>:<bytes>, lists l..e and dictionaries d..e, whose keys are byte strings. Only
// reading is needed here: what strata sends has a fixed form and is written out where it
// is sent. An answer comes from a stranger: nothing in it is trusted to be well formed,
// and what is read is bounded by the answer's length and by how deep it may nest.

// value is one bencoded value: exactly one of the four kinds.
type value struct {
	kind byte // 'i' an integer, 's' a byte string, 'l' a list, 'd' a dictionary
	num  int64
	text string
	list []value
	dict map[string]value
}

// maxDepth is how deep lists and dictionaries may lie in one another in a tracker's answer
// and in a packet of the DHT. A scrape has three levels, a packet two; anything much deeper
// is neither.
const maxDepth = 8

var errBencoding = errors.New("it is not bencoded as a tracker's answer is")

// decode reads one bencoded value, which must be all of data but for line ends behind it.
// Some trackers write the keys of a dictionary out of their order, so no
// order is asked for; of a key that comes twice the first counts.
func decode(data []byte) (value, error) {
	v, rest, err := decodeValue(data, maxDepth)
	if err != nil {
		return value{}, err
	}
	for _, c := range rest {
		if c != '\n' && c != '\r' {
			return value{}, errBencoding
		}
	}
	return v, nil
}

// decodeValue reads the one bencoded value data begins with and returns what follows it.
// room is how many levels of lists and dictionaries may still lie inside it.
func decodeValue(data []byte, room int) (value, []byte, error) {
	if len(data) == 0 || room < 0 {
		return value{}, nil, errBencoding
	}
	switch c := data[0]; {
	case c == 'i':
		end := 1
		for end < len(data) && data[end] != 'e' {
			end++
		}
		// 20 characters hold every number of 64 bits; a longer run of digits is no number
		// strata could use.
		if end == len(data) || end > 21 {
			return value{}, nil, errBencoding
		}
		num, err := strconv.ParseInt(string(data[1:end]), 10, 64)
		if err != nil {
			return value{}, nil, errBencoding
		}
		return value{kind: 'i', num: num}, data[end+1:], nil
	case c >= '0' && c <= '9':
		text, rest, err := decodeString(data)
		return value{kind: 's', text: text}, rest, err
	case c == 'l':
		v := value{kind: 'l'}
		data = data[1:]
		for len(data) > 0 && data[0] != 'e' {
			item, rest, err := decodeValue(data, room-1)
			if err != nil {
				return value{}, nil, err
			}
			v.list, data = append(v.list, item), rest
		}
		if len(data) == 0 {
			return value{}, nil, errBencoding
		}
		return v, data[1:], nil
	case c == 'd':
		v := value{kind: 'd', dict: map[string]value{}}
		data = data[1:]
		for len(data) > 0 && data[0] != 'e' {
			key, rest, err := decodeString(data)
			if err != nil {
				return value{}, nil, err
			}
			item, rest, err := decodeValue(rest, room-1)
			if err != nil {
				return value{}, nil, err
			}
			if _, twice := v.dict[key]; !twice {
				v.dict[key] = item
			}
			data = rest
		}
		if len(data) == 0 {
			return value{}, nil, errBencoding
		}
		return v, data[1:], nil
	}
	return value{}, nil, errBencoding
}

// decodeString reads <length>:<bytes>. The length is held against what is there before
// anything is taken, so a length of gigabytes costs nothing.
func decodeString(data []byte) (string, []byte, error) {
	colon := 0
	for colon < len(data) && data[colon] >= '0' && data[colon] <= '9' {
		colon++
	}
	if colon == 0 || colon > 10 || colon == len(data) || data[colon] != ':' {
		return "", nil, errBencoding
	}
	length, err := strconv.Atoi(string(data[:colon]))
	if err != nil || length > len(data)-colon-1 {
		return "", nil, errBencoding
	}
	start := colon + 1
	return string(data[start : start+length]), data[start+length:], nil
}
