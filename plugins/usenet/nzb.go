package usenet

// The NZB file: the list of Message-IDs another program needs to fetch a post (NZB 1.1
// specification). strata writes one for a post whose every article it
// knows; an indexer's own NZB is passed on as it comes (newznab.go).

import (
	"bytes"
	"encoding/xml"
	"strconv"
)

const nzbType = "application/x-nzb"

// writeNZB lists the articles of a post. The post must be listed in full.
func writeNZB(p *post) []byte {
	var b bytes.Buffer
	text := func(s string) {
		xml.EscapeText(&b, []byte(s)) // a write into a buffer cannot fail
	}
	b.WriteString(xml.Header)
	b.WriteString(`<!DOCTYPE nzb PUBLIC "-//newzBin//DTD NZB 1.1//EN" "http://www.newzbin.com/DTD/nzb/nzb-1.1.dtd">` + "\n")
	b.WriteString(`<nzb xmlns="http://www.newzbin.com/DTD/2003/nzb">` + "\n")
	b.WriteString(` <head>` + "\n  " + `<meta type="title">`)
	text(p.title())
	b.WriteString(`</meta>` + "\n </head>\n" + ` <file poster="`)
	text(p.poster)
	b.WriteString(`" date="` + strconv.FormatInt(max(p.date.Unix(), 0), 10) + `" subject="`)
	text(p.subject)
	b.WriteString(`">` + "\n  <groups>\n")
	for _, group := range p.groups {
		b.WriteString("   <group>")
		text(group)
		b.WriteString("</group>\n")
	}
	b.WriteString("  </groups>\n  <segments>\n")
	for _, a := range p.parts {
		b.WriteString(`   <segment bytes="` + strconv.FormatInt(a.bytes, 10) + `" number="` + strconv.Itoa(a.number) + `">`)
		text(a.id)
		b.WriteString("</segment>\n")
	}
	b.WriteString("  </segments>\n </file>\n</nzb>\n")
	return b.Bytes()
}
