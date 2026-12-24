package web

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// The proof that a call to EmailZit comes from the HostZit on the same
// server (EmailZit's review of 2026-12-24). EmailZit takes the hosting
// user IDs (web-uids) only from this machine; an address does not prove
// that behind 1:1 NAT or a shared NAT address, so the call is signed with
// a key that only this machine can read: the local API socket hands it out
// to root and the emailzit user only (SO_PEERCRED), and a HostZit on
// another machine never sees it. The key is new at every start; EmailZit
// asks the socket again when a proof does not match the key it kept.
//
//	X-Zit-Local-Time:  the Unix time of the call
//	X-Zit-Local-Proof: base64url(HMAC-SHA256(key, "zit-local-v1\n" + method +
//	                   "\n" + path + "\n" + time + "\n" + hex(SHA-256(body))))
const (
	localProofHeader     = "X-Zit-Local-Proof"
	localProofTimeHeader = "X-Zit-Local-Time"
)

// localProofKey is this process's key of the proofs.
var localProofKey = sync.OnceValue(func() []byte {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		panic("no random numbers: " + err.Error())
	}
	return k
})

// localProofMAC is the proof of one call under key.
func localProofMAC(key []byte, method, path, ts string, body []byte) string {
	sum := sha256.Sum256(body)
	m := hmac.New(sha256.New, key)
	m.Write([]byte("zit-local-v1\n" + method + "\n" + path + "\n" + ts + "\n" + hex.EncodeToString(sum[:])))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

// localProofHeaders are the headers of one call to the EmailZit on this
// server.
func localProofHeaders(method, path string, body []byte, now time.Time) http.Header {
	ts := strconv.FormatInt(now.Unix(), 10)
	h := http.Header{}
	h.Set(localProofTimeHeader, ts)
	h.Set(localProofHeader, localProofMAC(localProofKey(), method, path, ts, body))
	return h
}

// apiLocalProof hands the key out over the local socket (checked peers
// only: root and the emailzit user).
func (s *Server) apiLocalProof(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"key": base64.StdEncoding.EncodeToString(localProofKey())})
}
