package host

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"

	"github.com/SaibotiX/strata/sdk"
)

// pinForm is a fingerprint as the contract writes it: a SHA-256 in lower-case hex.
var pinForm = regexp.MustCompile(`^[0-9a-f]{64}$`)

// CheckSecurity says whether sec names a protection this host knows, and with a pin one
// that can be held against a certificate. It is asked before anybody is contacted: a
// plugin's mistake is no reason to connect. The fake host of the test kit asks it too.
func CheckSecurity(sec sdk.Security) error {
	switch sec.Mode {
	case sdk.Plain, sdk.TLS, sdk.Unverified:
		return nil
	case sdk.Pinned:
		if !pinForm.MatchString(sec.Pin) {
			return fmt.Errorf("a pinned connection needs the fingerprint of its certificate, "+
				"a SHA-256 as %d hexadecimal digits in lower case, not %q", sdk.PinLength, sec.Pin)
		}
		return nil
	}
	return fmt.Errorf("this strata does not know the connection security %q", sec.Mode)
}

// Fingerprint is the SHA-256 of a certificate as it was sent, the way sdk.Certificate
// writes it.
func Fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// MeetsPin says whether a server that shows the certificate with the fingerprint shown may
// be taken under pin, and if not, why, in the words both hosts use. signed says that the
// pin names an authority in the chain the server showed, which signed that certificate.
func MeetsPin(pin, shown string, signed bool) error {
	if pin == shown || signed {
		return nil
	}
	return fmt.Errorf("it shows another certificate than the one that is pinned: SHA-256 %s", shown)
}

// tlsConfig is how every encrypted connection is made. Only the mode TLS has the library
// hold the certificate against the public authorities; in the other two the host judges
// what was shown itself, once the handshake has proven that the server holds its key.
func (h *Host) tlsConfig(serverName string, mode sdk.SecurityMode) *tls.Config {
	return &tls.Config{ServerName: serverName, RootCAs: h.opts.RootCAs, MinVersion: tls.VersionTLS12,
		InsecureSkipVerify: mode == sdk.Pinned || mode == sdk.Unverified}
}

// judge holds what a server showed against the mode the plugin asked for, and returns what
// the plugin is told of it. chain is as the server sent it, its own certificate first.
func (h *Host) judge(chain []*x509.Certificate, name string, sec sdk.Security) (sdk.Certificate, error) {
	if len(chain) == 0 {
		return sdk.Certificate{}, errors.New("it showed no certificate")
	}
	own := chain[0]
	shown := sdk.Certificate{Fingerprint: Fingerprint(own.Raw), NotAfter: own.NotAfter.UTC(),
		Vouched: sec.Mode == sdk.TLS || h.vouched(chain, name)}
	if sec.Mode == sdk.Pinned {
		if err := MeetsPin(sec.Pin, shown.Fingerprint, signedByPin(chain, sec.Pin)); err != nil {
			return sdk.Certificate{}, err
		}
	}
	return shown, nil
}

// vouched says whether the public authorities vouch for a certificate under name today,
// as the mode TLS asks.
func (h *Host) vouched(chain []*x509.Certificate, name string) bool {
	_, err := chain[0].Verify(x509.VerifyOptions{Roots: h.opts.RootCAs, Intermediates: pool(chain[1:]), DNSName: name})
	return err == nil
}

// signedByPin says whether pin names an authority among the certificates the server showed
// that signed the server's own, directly or through others shown, all of them holding
// today. That is the second way a hub's keyprint may be met (ADC-EXT 3.16: "the root of
// the valid signature chain covering the certificate"). A certificate that is merely sent
// along proves nothing: anybody can send the pinned one behind their own.
func signedByPin(chain []*x509.Certificate, pin string) bool {
	for i, authority := range chain[1:] {
		if Fingerprint(authority.Raw) != pin {
			continue
		}
		others := append(append([]*x509.Certificate(nil), chain[1:1+i]...), chain[2+i:]...)
		_, err := chain[0].Verify(x509.VerifyOptions{Roots: pool([]*x509.Certificate{authority}),
			Intermediates: pool(others), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
		return err == nil
	}
	return false
}

func pool(certificates []*x509.Certificate) *x509.CertPool {
	p := x509.NewCertPool()
	for _, c := range certificates {
		p.AddCert(c)
	}
	return p
}
