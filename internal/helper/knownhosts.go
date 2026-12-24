package helper

import (
	"errors"
	"fmt"
	"net"
	"os"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// SFTP backup servers are checked against one known-hosts file: restic's
// (resticHosts, which ssh fills on the first connection with
// StrictHostKeyChecking=accept-new). The older archive backups (fetch and
// list over SFTP) used to accept any host key when none was saved in the
// settings; now they use the same file: a server seen before must show
// the same key, a new one is learned once and kept.

var knownHostsMu sync.Mutex

// checkKnownHost is an ssh.HostKeyCallback over the file: a known host
// must show a key of its line, an unknown one is added to the file.
func checkKnownHost(file, host string, remote net.Addr, key ssh.PublicKey) error {
	if file == "" {
		return errors.New("no known-hosts file")
	}
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	cb, err := openKnownHosts(file)
	if err != nil {
		return err
	}
	err = cb(host, remote, key)
	var ke *knownhosts.KeyError
	switch {
	case err == nil:
		return nil
	case errors.As(err, &ke) && len(ke.Want) == 0:
		// a server never seen: learn its key (as ssh accept-new does)
		f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND|noFollowFile, 0o600) // #nosec G304 -- the helper's own file
		if err != nil {
			return fmt.Errorf("known hosts: %w", err)
		}
		_, werr := f.WriteString(knownhosts.Line([]string{knownhosts.Normalize(host)}, key) + "\n")
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		return werr
	case errors.As(err, &ke):
		return fmt.Errorf("the host key of %s (%s) is not the one this server saved on the first connection; if the backup server was really reinstalled, remove its line from %s", host, ssh.FingerprintSHA256(key), file)
	}
	return err
}

// openKnownHosts reads the file (made empty when missing).
func openKnownHosts(file string) (ssh.HostKeyCallback, error) {
	f, err := os.OpenFile(file, os.O_CREATE|os.O_RDONLY|noFollowFile, 0o600) // #nosec G304 -- the helper's own file
	if err != nil {
		return nil, fmt.Errorf("known hosts: %w", err)
	}
	_ = f.Close()
	cb, err := knownhosts.New(file)
	if err != nil {
		return nil, fmt.Errorf("known hosts: %w", err)
	}
	return cb, nil
}

// knownHostAlgos are the host key algorithms of the keys the file knows
// for the server, for ssh.ClientConfig.HostKeyAlgorithms: without them the
// server may offer another type of key (ecdsa instead of the ed25519 that
// ssh saved) and a known server looks changed. Empty = all (unknown server).
func knownHostAlgos(file, host string, remote net.Addr) []string {
	knownHostsMu.Lock()
	defer knownHostsMu.Unlock()
	cb, err := openKnownHosts(file)
	if err != nil {
		return nil
	}
	var ke *knownhosts.KeyError
	if !errors.As(cb(host, remote, probeKey{}), &ke) {
		return nil
	}
	var out []string
	add := func(a ...string) {
		for _, x := range a {
			if !contains(out, x) {
				out = append(out, x)
			}
		}
	}
	for _, k := range ke.Want {
		switch t := k.Key.Type(); t {
		case ssh.KeyAlgoRSA:
			add(ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA)
		default:
			add(t)
		}
	}
	return out
}

// probeKey matches no line: asking for it lists the keys known for a host.
type probeKey struct{}

func (probeKey) Type() string                        { return "hostzit-probe" }
func (probeKey) Marshal() []byte                     { return []byte("hostzit-probe") }
func (probeKey) Verify([]byte, *ssh.Signature) error { return errors.New("probe key") }
