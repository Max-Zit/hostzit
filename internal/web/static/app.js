// HostZit panels: small progressive enhancements (the panels work
// without JavaScript). No inline scripts: the CSP allows only this file.
(function () {
  "use strict";
  var root = document.documentElement;

  function storedTheme() {
    try { return localStorage.getItem("wz-theme"); } catch (e) { return null; }
  }
  var t = storedTheme();
  if (t === "light" || t === "dark") root.setAttribute("data-theme", t);

  function currentTheme() {
    var a = root.getAttribute("data-theme");
    if (a) return a;
    return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  }

  // Rows of a form: data-add-row clones a template into its rows (__KEY__
  // becomes a new key), data-remove-row removes the row it is in.
  var rowSeq = 0;
  document.addEventListener("click", function (ev) {
    var add = ev.target.closest("[data-add-row]");
    if (add) {
      var tpl = document.getElementById(add.getAttribute("data-add-row"));
      var rows = document.getElementById(add.getAttribute("data-rows"));
      if (!tpl || !rows) return;
      var node = tpl.content.cloneNode(true);
      var key = "n" + Date.now().toString(36) + (rowSeq++);
      Array.prototype.forEach.call(node.querySelectorAll("[name],[value]"), function (el) {
        if (el.value && el.value.indexOf("__KEY__") >= 0) el.value = el.value.replace("__KEY__", key);
      });
      rows.appendChild(node);
      return;
    }
    var rm = ev.target.closest("[data-remove-row]");
    if (rm) {
      var row = rm.closest("[data-row]");
      if (row) row.remove();
    }
  });

  // A select with data-switch=NAME shows the parts marked data-show=NAME
  // whose data-when lists its value (and disables the hidden inputs).
  Array.prototype.forEach.call(document.querySelectorAll("select[data-switch]"), function (sel) {
    var name = sel.getAttribute("data-switch");
    var parts = document.querySelectorAll("[data-show=\"" + name + "\"]");
    function sync() {
      Array.prototype.forEach.call(parts, function (p) {
        var on = (" " + p.getAttribute("data-when") + " ").indexOf(" " + sel.value + " ") >= 0;
        p.hidden = !on;
        Array.prototype.forEach.call(p.querySelectorAll("input,select,textarea"), function (el) { el.disabled = !on; });
      });
    }
    sel.addEventListener("change", sync);
    sync();
  });

  // A search field with data-filter=SELECTOR hides the [data-text] items in
  // it that do not contain the typed text.
  Array.prototype.forEach.call(document.querySelectorAll("input[data-filter]"), function (q) {
    var box = document.querySelector(q.getAttribute("data-filter"));
    if (!box) return;
    q.addEventListener("input", function () {
      var f = q.value.toLowerCase();
      Array.prototype.forEach.call(box.querySelectorAll("[data-text]"), function (el) {
        el.hidden = f && el.getAttribute("data-text").toLowerCase().indexOf(f) < 0;
      });
    });
  });

  // A checkbox with data-part shows the part of a form it switches on.
  Array.prototype.forEach.call(document.querySelectorAll("input[data-part]"), function (cb) {
    var part = document.getElementById(cb.getAttribute("data-part"));
    function sync() { if (part) part.hidden = !cb.checked; }
    cb.addEventListener("change", sync);
    sync();
  });

  document.addEventListener("click", function (ev) {
    var el = ev.target.closest("[data-theme-toggle],[data-toggle],[data-close],[data-copy]");
    if (!el) return;
    if (el.hasAttribute("data-theme-toggle")) {
      var next = currentTheme() === "dark" ? "light" : "dark";
      root.setAttribute("data-theme", next);
      try { localStorage.setItem("wz-theme", next); } catch (e) { /* private mode */ }
    } else if (el.hasAttribute("data-toggle")) {
      var target = document.querySelector(el.getAttribute("data-toggle"));
      if (target) target.classList.toggle("open");
    } else if (el.hasAttribute("data-close")) {
      var c = document.querySelector(el.getAttribute("data-close"));
      if (c) c.classList.remove("open");
    } else if (el.hasAttribute("data-copy")) {
      var src = document.querySelector(el.getAttribute("data-copy"));
      if (!src || !navigator.clipboard) return;
      var text = src.tagName === "UL"
        ? Array.prototype.map.call(src.querySelectorAll("li"), function (li) { return li.textContent.trim(); }).join("\n")
        : src.textContent.trim();
      navigator.clipboard.writeText(text).then(function () {
        el.classList.add("done");
        setTimeout(function () { el.classList.remove("done"); }, 1500);
      });
    }
  });

  // Repeated form rows (web links): + adds a row from the <template> next to
  // the rows, × removes one; data-max limits the number of rows.
  document.addEventListener("click", function (ev) {
    var add = ev.target.closest("[data-add-row]");
    if (add) {
      var box = add.parentElement, rows = box.querySelector("[data-rows]"), tpl = box.querySelector("template[data-row-template]");
      if (!rows || !tpl) return;
      if (rows.children.length < (+add.getAttribute("data-max") || 20)) {
        rows.appendChild(tpl.content.cloneNode(true));
        var inputs = rows.lastElementChild.querySelectorAll("input");
        if (inputs.length) inputs[0].focus();
      }
      add.hidden = rows.children.length >= (+add.getAttribute("data-max") || 20);
      return;
    }
    var rm = ev.target.closest("[data-remove-row]");
    if (rm) {
      var box2 = rm.closest("fieldset"), b = box2 && box2.querySelector("[data-add-row]");
      rm.parentElement.remove();
      if (b) b.hidden = false;
    }
  });

  document.addEventListener("change", function (ev) {
    if (ev.target.matches("select[data-autosubmit],input[data-autosubmit]")) ev.target.form.submit();
  });

  document.addEventListener("submit", function (ev) {
    var b = ev.submitter;
    var msg = (b && b.getAttribute("data-confirm")) || ev.target.getAttribute("data-confirm");
    if (msg && !window.confirm(msg)) ev.preventDefault();
  });
})();

// Sidebar clock: the server's time, ticking every second from the value at
// page load (data-ms: Unix ms, data-off: zone offset in seconds).
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  var el = document.getElementById("clock");
  if (!el) return;
  var delta = Number(el.getAttribute("data-ms")) - Date.now();
  var off = Number(el.getAttribute("data-off")) * 1000;
  var pad = function (n) { return (n < 10 ? "0" : "") + n; };
  setInterval(function () {
    var d = new Date(Date.now() + delta + off); // read in UTC = server zone
    el.textContent = d.getUTCFullYear() + "-" + pad(d.getUTCMonth() + 1) + "-" + pad(d.getUTCDate()) + " " +
      pad(d.getUTCHours()) + ":" + pad(d.getUTCMinutes()) + ":" + pad(d.getUTCSeconds());
  }, 1000);
});

// Only one action menu open at a time.
document.addEventListener("toggle", function (ev) {
  "use strict";
  var d = ev.target;
  if (!(d instanceof HTMLDetailsElement) || !d.open || !d.classList.contains("pop")) return;
  document.querySelectorAll("details.pop[open]").forEach(function (o) { if (o !== d) o.open = false; });
}, true);

// Settings on a narrow screen: the side tabs scroll sideways; show the current one.
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  var on = document.querySelector(".sidetabs a.on");
  if (on && on.parentElement.scrollWidth > on.parentElement.clientWidth) {
    on.parentElement.scrollLeft = on.offsetLeft - 10;
  }
});

// Forms that wait for a long answer (scripts): show that the page is working.
document.addEventListener("submit", function (ev) {
  "use strict";
  var f = ev.target;
  if (ev.defaultPrevented || !f.hasAttribute("data-busy") || f.classList.contains("busy")) return;
  f.classList.add("busy");
  var p = document.createElement("p");
  p.className = "muted small busy-note";
  p.setAttribute("role", "status");
  p.textContent = f.getAttribute("data-busy");
  f.appendChild(p);
});

// "Select all" checkboxes (data-check-all="field name") and pages that wait
// for an agent (data-autorefresh: reload every 15 s while it is shown).
document.addEventListener("change", function (ev) {
  "use strict";
  var name = ev.target.getAttribute && ev.target.getAttribute("data-check-all");
  if (!name) return;
  ev.target.form.querySelectorAll('input[type=checkbox][name="' + name + '"]').forEach(function (c) { c.checked = ev.target.checked; });
});
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  if (document.querySelector("[data-autorefresh]")) {
    setTimeout(function () { window.location.reload(); }, 15000);
  }
});

// Report page: print (the browser can save it as PDF).
document.addEventListener("click", function (ev) {
  "use strict";
  if (ev.target.closest && ev.target.closest("[data-print]")) window.print();
});

// Remote desktop in its own window (only the remote screen, like a desktop
// app); if the browser blocks the window, the link opens in this page.
document.addEventListener("click", function (ev) {
  "use strict";
  var a = ev.target.closest && ev.target.closest("a[data-rdwin]");
  if (a) {
    var w = Math.min(screen.availWidth, 1600), h = Math.min(screen.availHeight, 960);
    var url = a.getAttribute("href").split("?")[0] + "?w=1";
    var name = (a.getAttribute("data-winname") || "czrd") + a.getAttribute("data-rdwin");
    var win = window.open(url, name, "popup=yes,width=" + w + ",height=" + h);
    if (win) {
      ev.preventDefault();
      win.focus();
      // A viewer in this page would be a second session: go back to the device.
      if (document.getElementById("rd") || document.getElementById("term")) window.location.href = url.replace(/\/(rd|terminal)\?w=1$/, "");
    }
    return;
  }
  if (ev.target.closest && ev.target.closest("[data-closewin]")) window.close();
});

// Country rules: names in the page's language, a search field and the
// chosen countries as chips that say what the rule will do with them.
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  var names = null;
  try { names = new Intl.DisplayNames([document.documentElement.lang || "en"], { type: "region" }); } catch (e) { names = null; }
  var cc = function (el) { var n = names && names.of(el.getAttribute("data-cc")); return n || el.getAttribute("data-name") || el.textContent; };
  document.querySelectorAll(".chip[data-cc], .geo-list span[data-cc]").forEach(function (el) { if (names) el.textContent = cc(el); });
  document.querySelectorAll("form.geo-form").forEach(function (form) {
    var mode = form.querySelector(".geo-mode"), head = form.querySelector(".geo-picked b"), chips = form.querySelector(".geo-chips"), none = form.querySelector(".geo-none");
    var boxes = Array.prototype.slice.call(form.querySelectorAll(".geo-list input[type=checkbox]"));
    var draw = function () {
      head.textContent = head.getAttribute("data-" + (mode.value || "off"));
      chips.textContent = "";
      var n = 0;
      boxes.forEach(function (b) {
        if (!b.checked) return;
        n++;
        var c = document.createElement("button");
        c.type = "button";
        c.className = "chip " + (mode.value === "block" ? "bad" : mode.value === "allow" ? "ok" : "");
        c.textContent = (b.hasAttribute("data-cc") ? cc(b) : b.getAttribute("data-name")) + " ×";
        c.addEventListener("click", function () { b.checked = false; draw(); });
        chips.appendChild(c);
      });
      none.hidden = n > 0;
    };
    mode.addEventListener("change", draw);
    boxes.forEach(function (b) { b.addEventListener("change", draw); });
    var f = form.querySelector(".geo-filter");
    f.addEventListener("input", function () {
      var q = f.value.trim().toLowerCase();
      form.querySelectorAll(".geo-list label").forEach(function (l) { l.hidden = q !== "" && l.textContent.toLowerCase().indexOf(q) < 0; });
      form.querySelectorAll(".geo-list fieldset").forEach(function (fs) { fs.hidden = !fs.querySelector("label:not([hidden])"); });
    });
    draw();
  });
});

// Backup destination: only the fields of the chosen kind.
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  var sel = document.querySelector("select[name=type]");
  if (!sel || !document.querySelector("[data-dest]")) return;
  var show = function () {
    document.querySelectorAll("[data-dest]").forEach(function (el) { el.hidden = el.getAttribute("data-dest") !== sel.value; });
  };
  sel.addEventListener("change", show);
  show();
});

// Security keys and passkeys (WebAuthn): adding a key on the account page
// and signing in with one on the code page. The server checks everything;
// this only passes the browser's answers on.
document.addEventListener("DOMContentLoaded", function () {
  "use strict";
  var reg = document.querySelector("form[data-webauthn-register]");
  var login = document.querySelector("[data-webauthn-login]");
  if (!reg && !login) return;
  function b64u(buf) {
    var s = "", b = new Uint8Array(buf);
    for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function unb64u(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var r = atob(s), b = new Uint8Array(r.length);
    for (var i = 0; i < r.length; i++) b[i] = r.charCodeAt(i);
    return b.buffer;
  }
  function say(box, text) {
    var m = box.querySelector("[data-webauthn-msg]");
    if (m) m.textContent = text || "";
  }
  function post(url, body, json) {
    return fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: json ? { "Content-Type": "application/json" } : { "Content-Type": "application/x-www-form-urlencoded" },
      body: body
    }).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (d) {
        if (!r.ok) throw new Error(d.error || ("HTTP " + r.status));
        return d;
      });
    });
  }
  var noKeys = !window.PublicKeyCredential || !navigator.credentials;
  if (reg) {
    if (noKeys) { say(reg, reg.getAttribute("data-unsupported") || "This browser cannot use security keys."); }
    reg.addEventListener("submit", function (ev) {
      ev.preventDefault();
      if (noKeys) return;
      var btn = reg.querySelector("button.primary");
      if (btn) btn.disabled = true;
      say(reg, "");
      post(reg.action, new URLSearchParams(new FormData(reg)).toString(), false).then(function (o) {
        return navigator.credentials.create({ publicKey: {
          challenge: unb64u(o.challenge),
          rp: { id: o.rp_id, name: o.rp_name },
          user: { id: unb64u(o.user_id), name: o.user_name, displayName: o.user_name },
          pubKeyCredParams: o.algs.map(function (a) { return { type: "public-key", alg: a }; }),
          excludeCredentials: o.exclude.map(function (c) { return { type: c.type, id: unb64u(c.id) }; }),
          authenticatorSelection: { userVerification: "preferred", residentKey: "discouraged" },
          attestation: "none", timeout: 120000
        } });
      }).then(function (cred) {
        return post("/account/2fa/key/finish", JSON.stringify({
          id: b64u(cred.rawId),
          client_data: b64u(cred.response.clientDataJSON),
          attestation: b64u(cred.response.attestationObject)
        }), true);
      }).then(function (d) {
        window.location = d.next || "/account#factors";
      }).catch(function (e) {
        say(reg, e && e.message ? e.message : String(e));
        if (btn) btn.disabled = false;
      });
    });
  }
  if (login) {
    var go = login.querySelector("[data-webauthn-go]");
    if (noKeys) { login.hidden = true; return; }
    go.addEventListener("click", function () {
      go.disabled = true;
      say(login, "");
      post("/login/2fa/key/begin", "", false).then(function (o) {
        return navigator.credentials.get({ publicKey: {
          challenge: unb64u(o.challenge), rpId: o.rp_id, timeout: 120000, userVerification: "preferred",
          allowCredentials: o.allow.map(function (c) { return { type: c.type, id: unb64u(c.id) }; })
        } });
      }).then(function (a) {
        return post("/login/2fa/key/finish", JSON.stringify({
          id: b64u(a.rawId),
          client_data: b64u(a.response.clientDataJSON),
          authenticator_data: b64u(a.response.authenticatorData),
          signature: b64u(a.response.signature),
          next: login.getAttribute("data-next") || "/"
        }), true);
      }).then(function (d) {
        window.location = d.next || "/";
      }).catch(function (e) {
        say(login, e && e.message ? e.message : String(e));
        go.disabled = false;
      });
    });
  }
});
