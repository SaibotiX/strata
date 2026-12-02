package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

// The launcher and a strata that already runs find each other over the address in the
// folder's configuration. Any program on this computer can take that address first, so the
// launcher trusts nothing that answers there until it has proved that it knows the folder's
// session token, and the token itself is never what proves it:
//
//	POST /api/proof    {"nonce": N}  ->  {"proof": HMAC-SHA256(token, the address and N)}
//	POST /api/session  with the token, only after the proof held  ->  {"url": entry link}
//
// The proof names the address it was asked at. So a program on strata's address cannot
// pass the question on to a strata of this folder that listens somewhere else.

// nonceLength is the length of the launcher's question: 32 random bytes in hexadecimal.
const nonceLength = 64

// proofOf is the answer only this folder's strata on addr can give to nonce.
func proofOf(token, addr, nonce string) []byte {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write([]byte("strata service\n" + addr + "\n" + nonce))
	return mac.Sum(nil)
}

// prove answers the launcher's question. It asks for no token: the answer is of use only
// to someone who already knows the token and wants to know whether this strata does.
func (s *Server) prove(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Nonce string `json:"nonce"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if raw, err := hex.DecodeString(in.Nonce); err != nil || len(in.Nonce) != nonceLength || len(raw) == 0 {
		writeError(w, http.StatusBadRequest, "The nonce must be 64 hexadecimal digits.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"proof": hex.EncodeToString(proofOf(s.access.token, s.opts.Addr, in.Nonce))})
}

// Running reports whether the strata of the folder with this token runs on addr, and
// returns a link that opens it. Whatever else listens there learns nothing from being asked
// and is not believed: neither its word that it is strata nor the address it names.
func Running(addr, token string) (link string, running bool) {
	raw := make([]byte, nonceLength/2)
	if _, err := rand.Read(raw); err != nil {
		return "", false
	}
	nonce := hex.EncodeToString(raw)
	client := &http.Client{
		Timeout: 3 * time.Second,
		// strata never redirects: an answer that does is not strata's.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	var proved struct {
		Proof string `json:"proof"`
	}
	if !ask(client, addr, "/api/proof", "", map[string]string{"nonce": nonce}, &proved) {
		return "", false
	}
	proof, err := hex.DecodeString(proved.Proof)
	if err != nil || !hmac.Equal(proof, proofOf(token, addr, nonce)) {
		return "", false
	}
	var session struct {
		URL string `json:"url"`
	}
	if !ask(client, addr, "/api/session", token, nil, &session) || !strings.HasPrefix(session.URL, "http://"+addr+"/") {
		return "", false
	}
	return session.URL, true
}

// ask posts one question to the service on addr and decodes its answer. token is sent only
// when it is not empty.
func ask(client *http.Client, addr, path, token string, question, answer any) bool {
	body, err := json.Marshal(question)
	if err != nil {
		return false
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+addr+path, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	res, err := client.Do(req)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	return res.StatusCode == http.StatusOK && json.NewDecoder(io.LimitReader(res.Body, maxJSON)).Decode(answer) == nil
}
