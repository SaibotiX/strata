// Package server is strata's face for the browser: a JSON API on 127.0.0.1, live streams
// of surveys, and the web interface as static files. It holds no product logic: every
// handler translates between HTTP and one use case of package core.
package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/SaibotiX/strata/internal/config"
	"github.com/SaibotiX/strata/internal/core"
	"github.com/SaibotiX/strata/internal/engine"
	"github.com/SaibotiX/strata/internal/ledger"
	"github.com/SaibotiX/strata/sdk"
)

//go:embed ui
var embedded embed.FS

// Options configure a Server.
type Options struct {
	// Addr is the loopback address the service is reached at, e.g. "127.0.0.1:7872".
	Addr string
	// Version is shown in the interface.
	Version string
	// Dir is the strata folder; themes are read from its "themes" folder.
	Dir string
	// Quit is called when the user asks strata to stop.
	Quit func()
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Server serves the interface and the API.
type Server struct {
	core   *core.Core
	opts   Options
	access *access
	ui     fs.FS
}

// New returns a Server over a Core.
func New(c *core.Core, opts Options) (*Server, error) {
	_, port, err := net.SplitHostPort(opts.Addr)
	if err != nil {
		return nil, fmt.Errorf("%q is not an address like 127.0.0.1:7872", opts.Addr)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Quit == nil {
		opts.Quit = func() {}
	}
	ui, err := fs.Sub(embedded, "ui")
	if err != nil {
		return nil, err
	}
	return &Server{core: c, opts: opts, ui: ui, access: &access{token: c.Token(), port: port, now: opts.Now}}, nil
}

// EntryURL returns an address that opens the interface and admits whoever opens it, once
// and soon: it carries a one-time code, never the session token.
func (s *Server) EntryURL(path string) (string, error) {
	code, err := s.access.newCode()
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(path, "/") {
		path = "/"
	}
	return "http://" + s.opts.Addr + path + "#enter=" + code, nil
}

// pages are the addresses of the interface; each is served the same shell.
var pages = []string{"/{$}", "/search", "/files", "/file/{id}", "/memory", "/networks", "/settings"}

// Handler returns the HTTP handler of the whole service.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	for _, page := range pages {
		mux.HandleFunc("GET "+page, s.page)
	}
	mux.Handle("GET /assets/", http.StripPrefix("/assets/", s.assets()))
	mux.HandleFunc("GET /theme.css", s.theme)
	mux.HandleFunc("GET /opensearch.xml", s.openSearch)
	mux.HandleFunc("POST /api/enter", s.enter)
	mux.HandleFunc("POST /api/proof", s.prove)

	api := http.NewServeMux()
	api.HandleFunc("GET /api/status", s.status)
	api.HandleFunc("PUT /api/settings", s.saveSettings)
	api.HandleFunc("POST /api/session", s.session)
	api.HandleFunc("POST /api/quit", s.quit)
	api.HandleFunc("GET /api/networks", s.networks)
	api.HandleFunc("PUT /api/networks/{id}", s.saveNetwork)
	api.HandleFunc("POST /api/networks/{id}/sources", s.saveSource)
	api.HandleFunc("DELETE /api/networks/{id}/sources/{row}", s.removeSource)
	api.HandleFunc("DELETE /api/networks/{id}/certificates", s.forgetCertificates)
	api.HandleFunc("POST /api/networks/{id}/check", s.check)
	api.HandleFunc("POST /api/networks/{id}/handoff", s.handoff)
	api.HandleFunc("GET /api/search", s.search)
	api.HandleFunc("GET /api/files", s.files)
	api.HandleFunc("POST /api/files", s.addFile)
	api.HandleFunc("POST /api/files/path", s.addPath)
	api.HandleFunc("GET /api/files/{id}", s.file)
	api.HandleFunc("PUT /api/files/{id}", s.saveFile)
	api.HandleFunc("DELETE /api/files/{id}", s.removeFile)
	api.HandleFunc("POST /api/files/{id}/leads", s.addLead)
	api.HandleFunc("DELETE /api/files/{id}/leads", s.removeLead)
	api.HandleFunc("GET /api/files/{id}/survey", s.locate)
	api.HandleFunc("GET /api/measures", s.measures)
	api.HandleFunc("POST /api/plugins/inspect", s.inspectPlugin)
	api.HandleFunc("POST /api/plugins", s.installPlugin)
	api.HandleFunc("DELETE /api/plugins/{id}", s.removePlugin)
	mux.Handle("/api/", s.access.api(api))
	return s.access.wrap(mux)
}

// assets serves the interface's files. They may be loaded by strata's own pages only, with
// one exception: a browser fetches the icon of a search engine itself, without an origin,
// and the icon is no secret.
func (s *Server) assets() http.Handler {
	files := http.FileServerFS(s.ui)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "icon.svg" {
			w.Header().Set("Cross-Origin-Resource-Policy", "cross-origin")
		}
		files.ServeHTTP(w, r)
	})
}

// page serves the interface's shell. A visit started by another site gets a page that
// waits for a click instead, so no website can make strata ask networks.
func (s *Server) page(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if arrivedFromElsewhere(r) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		target := html.EscapeString(r.URL.RequestURI())
		fmt.Fprintf(w, `<!doctype html><html lang="en"><meta charset="utf-8"><title>strata</title>
<link rel="stylesheet" href="/assets/style.css"><main class="gate"><h1>strata</h1>
<p>Another page sent you here. strata only asks networks when you tell it to.</p>
<p><a class="button" href="%s">Continue to strata</a></p></main></html>`, target)
		return
	}
	http.ServeFileFS(w, r, s.ui, "index.html")
}

// theme serves the CSS file the user chose, or nothing.
func (s *Server) theme(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	name := s.core.Config().Theme
	if name == "" {
		return
	}
	css, err := os.ReadFile(filepath.Join(s.opts.Dir, "themes", name))
	if err != nil {
		fmt.Fprintf(w, "/* the theme %s could not be read */\n", strings.ReplaceAll(name, "*/", ""))
		return
	}
	w.Write(css)
}

// openSearch describes strata as a search engine, so a browser can add it to its address bar.
func (s *Server) openSearch(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/opensearchdescription+xml; charset=utf-8")
	base := "http://" + s.opts.Addr
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?>
<OpenSearchDescription xmlns="http://a9.com/-/spec/opensearch/1.1/">
  <ShortName>strata</ShortName>
  <Description>Ask every network at once</Description>
  <InputEncoding>UTF-8</InputEncoding>
  <Image width="16" height="16" type="image/svg+xml">%s/assets/icon.svg</Image>
  <Url type="text/html" method="get" template="%s/search?q={searchTerms}"/>
</OpenSearchDescription>
`, base, base)
}

func (s *Server) enter(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Code string `json:"code"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	token, ok := s.access.redeem(in.Code)
	if !ok {
		writeError(w, http.StatusForbidden, "This link no longer opens strata. Start strata again to get a fresh one.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

func (s *Server) session(w http.ResponseWriter, r *http.Request) {
	url, err := s.EntryURL(r.URL.Query().Get("to"))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"url": url})
}

func (s *Server) quit(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]bool{"stopping": true})
	go s.opts.Quit()
}

func (s *Server) status(w http.ResponseWriter, r *http.Request) {
	cfg := s.core.Config()
	themes := []string{}
	if entries, err := os.ReadDir(filepath.Join(s.opts.Dir, "themes")); err == nil {
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".css") {
				themes = append(themes, e.Name())
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version":      s.opts.Version,
		"dir":          s.opts.Dir,
		"recheck_days": cfg.Recheck(),
		"theme":        cfg.Theme,
		"themes":       themes,
		"problems":     s.core.Problems(),
	})
}

func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RecheckDays *int    `json:"recheck_days"`
		Theme       *string `json:"theme"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	err := s.core.Configure(func(cfg *config.Config) {
		if in.RecheckDays != nil {
			cfg.RecheckDays = in.RecheckDays
		}
		if in.Theme != nil {
			cfg.Theme = *in.Theme
		}
	})
	if err != nil {
		writeError(w, http.StatusBadRequest, sentence(err.Error()))
		return
	}
	s.status(w, r)
}

func (s *Server) networks(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.core.Networks())
}

func (s *Server) saveNetwork(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var in struct {
		Off    *bool             `json:"off"`
		Values map[string]string `json:"values"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.Values != nil {
		if err := s.core.SaveSettings(id, in.Values); err != nil {
			s.fail(w, err)
			return
		}
	}
	if in.Off != nil {
		if err := s.core.SetOff(id, *in.Off); err != nil {
			s.fail(w, err)
			return
		}
	}
	view, err := s.core.Network(id)
	s.reply(w, view, err)
}

func (s *Server) saveSource(w http.ResponseWriter, r *http.Request) {
	var in core.SourceInput
	if !readJSON(w, r, &in) {
		return
	}
	if _, err := s.core.SaveSource(r.PathValue("id"), in); err != nil {
		s.fail(w, err)
		return
	}
	view, err := s.core.Network(r.PathValue("id"))
	s.reply(w, view, err)
}

func (s *Server) removeSource(w http.ResponseWriter, r *http.Request) {
	if err := s.core.RemoveSource(r.PathValue("id"), r.PathValue("row")); err != nil {
		s.fail(w, err)
		return
	}
	view, err := s.core.Network(r.PathValue("id"))
	s.reply(w, view, err)
}

func (s *Server) forgetCertificates(w http.ResponseWriter, r *http.Request) {
	if err := s.core.ForgetCertificates(r.PathValue("id")); err != nil {
		s.fail(w, err)
		return
	}
	view, err := s.core.Network(r.PathValue("id"))
	s.reply(w, view, err)
}

func (s *Server) check(w http.ResponseWriter, r *http.Request) {
	view, err := s.core.Check(r.Context(), r.PathValue("id"))
	s.reply(w, view, err)
}

func (s *Server) handoff(w http.ResponseWriter, r *http.Request) {
	var sighting sdk.Sighting
	if !readJSON(w, r, &sighting) {
		return
	}
	doc, err := s.core.Handoff(r.Context(), r.PathValue("id"), sighting)
	s.reply(w, doc, err)
}

func (s *Server) search(w http.ResponseWriter, r *http.Request) {
	survey, err := s.core.Search(r.URL.Query().Get("q"))
	if err != nil {
		s.fail(w, err)
		return
	}
	s.stream(w, r, survey)
}

func (s *Server) locate(w http.ResponseWriter, r *http.Request) {
	survey, err := s.core.Locate(r.PathValue("id"), r.URL.Query().Get("fresh") == "1")
	if err != nil {
		s.fail(w, err)
		return
	}
	s.stream(w, r, survey)
}

// stream writes a survey as it happens, one JSON event per line, and ends after the last
// event once everything that follows from the survey is booked.
func (s *Server) stream(w http.ResponseWriter, r *http.Request, survey *core.Survey) {
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no")
	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	err := survey.Follow(r.Context(), 0, func(e engine.Event) error {
		if e.Kind == engine.KindDone {
			select { // the reader reloads the file when it sees "done": by then it must be booked
			case <-survey.Settled():
			case <-r.Context().Done():
				return r.Context().Err()
			}
		}
		if e.Sighting != nil && e.Sighting.Handoff == "" && e.Sighting.Memo != "" {
			trimmed := *e.Sighting
			trimmed.Memo = "" // only a hand-off needs the memo back
			e.Sighting = &trimmed
		}
		if err := enc.Encode(e); err != nil {
			return err
		}
		if flusher != nil {
			flusher.Flush()
		}
		return nil
	})
	_ = err // the reader left, or the survey ended: either way the stream is over
}

func (s *Server) files(w http.ResponseWriter, r *http.Request) {
	files, err := s.core.Files()
	if files == nil {
		files = []core.FileView{}
	}
	s.reply(w, files, err)
}

// addFile reads a file sent by the browser, computes its passport and adds it to the
// library. The bytes pass through once and are not kept.
func (s *Server) addFile(w http.ResponseWriter, r *http.Request) {
	if r.ContentLength < 0 {
		writeError(w, http.StatusLengthRequired, "The size of the file must be known before it is sent.")
		return
	}
	file, err := s.core.AddFile(r.Context(), r.Body, r.ContentLength, r.URL.Query().Get("label"), "")
	s.reply(w, file, err)
}

func (s *Server) addPath(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Path string `json:"path"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	file, err := s.core.AddPath(r.Context(), in.Path)
	s.reply(w, file, err)
}

func (s *Server) file(w http.ResponseWriter, r *http.Request) {
	detail, err := s.core.File(r.PathValue("id"))
	s.reply(w, detail, err)
}

func (s *Server) saveFile(w http.ResponseWriter, r *http.Request) {
	var in struct {
		ByName *bool `json:"by_name"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if in.ByName != nil {
		if err := s.core.SetByName(r.PathValue("id"), *in.ByName); err != nil {
			s.fail(w, err)
			return
		}
	}
	s.file(w, r)
}

func (s *Server) removeFile(w http.ResponseWriter, r *http.Request) {
	if err := s.core.RemoveFile(r.PathValue("id")); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"removed": true})
}

// addLead records a link for a file, or changes whether a link it has may be passed on.
func (s *Server) addLead(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Link   string `json:"link"`
		Shared bool   `json:"shared"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	lead, err := s.core.AddLead(r.PathValue("id"), in.Link, in.Shared)
	s.reply(w, lead, err)
}

// removeLead takes a link back. The link travels in the body, like every other one: an
// address is kept in more places than a body is.
func (s *Server) removeLead(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Link string `json:"link"`
	}
	if !readJSON(w, r, &in) {
		return
	}
	if err := s.core.RemoveLead(r.PathValue("id"), in.Link); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"removed": true})
}

func (s *Server) measures(w http.ResponseWriter, r *http.Request) {
	measures, err := s.core.Measures()
	s.reply(w, measures, err)
}

// pluginFile reads a plugin file sent by the browser.
func (s *Server) pluginFile(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	wasm, err := io.ReadAll(http.MaxBytesReader(w, r.Body, core.MaxPluginSize+1))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "That file is too large to be a plugin.")
		return nil, false
	}
	return wasm, true
}

// inspectPlugin shows what a plugin file is and what it would be allowed, without installing it.
func (s *Server) inspectPlugin(w http.ResponseWriter, r *http.Request) {
	wasm, ok := s.pluginFile(w, r)
	if !ok {
		return
	}
	offer, err := s.core.InspectPlugin(r.Context(), wasm)
	s.reply(w, offer, err)
}

// installPlugin installs the plugin file the user approved by its hash.
func (s *Server) installPlugin(w http.ResponseWriter, r *http.Request) {
	wasm, ok := s.pluginFile(w, r)
	if !ok {
		return
	}
	view, err := s.core.InstallPlugin(r.Context(), wasm, r.URL.Query().Get("hash"))
	s.reply(w, view, err)
}

func (s *Server) removePlugin(w http.ResponseWriter, r *http.Request) {
	if err := s.core.RemovePlugin(r.Context(), r.PathValue("id")); err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"removed": true})
}

// reply writes a value, or the error that stood in its way.
func (s *Server) reply(w http.ResponseWriter, value any, err error) {
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, value)
}

// fail turns an error into the answer a person can act on.
func (s *Server) fail(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, core.ErrInvalid):
		status = http.StatusBadRequest
	case errors.Is(err, core.ErrNoNetwork), errors.Is(err, ledger.ErrNoFile), errors.Is(err, ledger.ErrNoLead):
		status = http.StatusNotFound
	case errors.Is(err, context.Canceled):
		status = 499 // the reader left
	case errors.Is(err, sdk.ErrUnsupported):
		status = http.StatusBadRequest
	}
	writeError(w, status, sentence(strings.TrimPrefix(err.Error(), core.ErrInvalid.Error()+": ")))
}

// sentence makes an error message read as a sentence.
func sentence(text string) string {
	if text == "" {
		return text
	}
	text = strings.ToUpper(text[:1]) + text[1:]
	if !strings.HasSuffix(text, ".") && !strings.HasSuffix(text, "?") && !strings.HasSuffix(text, "!") {
		text += "."
	}
	return text
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(value)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

// maxJSON bounds a JSON request; the largest is a sighting with its memo.
const maxJSON = 1 << 20

// readJSON decodes a JSON request, answering the request itself if that fails.
func readJSON(w http.ResponseWriter, r *http.Request, into any) bool {
	body := http.MaxBytesReader(w, r.Body, maxJSON)
	if err := json.NewDecoder(body).Decode(into); err != nil {
		writeError(w, http.StatusBadRequest, "The request could not be read: "+strconv.Quote(err.Error())+".")
		return false
	}
	return true
}
