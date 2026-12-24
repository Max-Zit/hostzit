package web

import (
	"html"
	"io"
	"net/http"
)

// bouncePage answers 200 with a small fixed page that opens target, a
// local path the caller has already checked, from this site: a meta
// refresh and a link, no script (the policy forbids inline scripts) and no
// text from the request.
//
// Why: the session cookie is SameSite=Strict. On a navigation that began
// on another site (a sign-in provider, a billing system, FullZit) the
// browser does not send it, and it does not send it on redirects of that
// navigation either: a redirect after setting the cookie lands on the
// sign-in page although the session exists. A navigation that this page
// starts is one from this site, so the cookie goes with it.
//
// Users: the re-open page of CONNECT, the company sign-in (callback and
// the step to the second factor), the one-time sign-in links, and the
// coming customer "Sign in with HostZit" flow.
func (s *Server) bouncePage(w http.ResponseWriter, lang, target, text string) {
	target = html.EscapeString(safeNext(target))
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	w.WriteHeader(http.StatusOK)
	// #nosec G705 -- the target is a checked local path, HTML-escaped; the texts are our own
	_, _ = io.WriteString(w, `<!doctype html>
<html lang="`+html.EscapeString(lang)+`"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="0;url=`+target+`"><title>HostZit</title><link rel="stylesheet" href="/static/app.css?v=`+assetVersion+`"></head>
<body class="guest"><main class="guest-main"><div class="guest-card"><p>`+html.EscapeString(text)+`</p>
<p><a class="btn primary" href="`+target+`">`+html.EscapeString(translate(lang, "Continue"))+`</a></p></div></main></body></html>
`)
}

// bounceErr is redirectErr for the answers that end a navigation from
// another site: the message goes into the (strict) flash cookie, and the
// page that shows it is opened by bouncePage, so the browser sends that
// cookie along.
func (s *Server) bounceErr(w http.ResponseWriter, r *http.Request, to, msg string) {
	lang := s.lang(r, userFrom(r))
	s.flash(w, r, "!"+translate(lang, msg))
	s.bouncePage(w, lang, to, translate(lang, "Sign in"))
}
