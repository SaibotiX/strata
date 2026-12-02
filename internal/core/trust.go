package core

// trusted is how the keys begin under which a plugin keeps the certificate of a server
// that makes its own: sdk.FirstUse writes them, one for each server, and nothing else is
// kept under that word. A key holds the
// server's name only as a hash, so strata can count them and empty them, and cannot say
// whose they are.
const trusted = "trust/"

// certificates returns how many servers a network knows by a certificate it keeps. A
// store that cannot be read counts as none here: the view of a network has no place for
// that failure, and ForgetCertificates reports it.
func (c *Core) certificates(id string) int {
	count, err := c.state.For(id, c.now).Count(trusted)
	if err != nil {
		return 0
	}
	return count
}

// ForgetCertificates has a network forget every certificate it took on first use. The
// next certificate each of its servers shows is then taken as that server's own, as the
// first one was. It is the remedy for a server whose operator replaced a certificate of
// their own making before it ended, which the network refuses until that end: a
// certificate nobody vouches for cannot be told from a stranger's in between, so the user
// decides, having asked the operator or knowing why it changed. What else the network
// keeps stays.
func (c *Core) ForgetCertificates(id string) error {
	if _, err := c.network(id); err != nil {
		return err
	}
	if err := c.state.For(id, c.now).Forget(trusted); err != nil {
		return err
	}
	c.forget() // a survey kept for replay still shows the refusal
	return nil
}
