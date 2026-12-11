// SPDX-License-Identifier: AGPL-3.0-or-later
// Lantern – det lilla JavaScript som behövs utöver htmx.
(function () {
  "use strict";

  // "/" fokuserar sökrutan.
  document.addEventListener("keydown", function (e) {
    var q = document.getElementById("q");
    var t = e.target;
    if (e.key === "/" && q && t !== q && !/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName)) {
      e.preventDefault();
      q.focus();
      q.select();
    }
  });

  // Kopiera-knappar i kodblock (även i förhandsvisningen).
  document.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest(".code-bar .copy");
    if (!b) return;
    var pre = b.closest(".codeblock").querySelector("pre");
    navigator.clipboard.writeText(pre.innerText.replace(/\n$/, "")).then(function () {
      b.textContent = "Copied ✓";
      setTimeout(function () { b.textContent = "Copy"; }, 1500);
    });
  });

  // ---------- Editor ----------
  var ta = document.getElementById("md");
  var hl = document.getElementById("hl");
  if (!ta || !hl) return;

  function esc(s) {
    return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  }
  function span(cls, s) { return '<span class="' + cls + '">' + s + "</span>"; }

  // Färgning av en rad inuti ett kodblock (enkel, skal-orienterad).
  function codeLine(line) {
    if (/^\s*#/.test(line)) return span("m-com", esc(line));
    var out = "", first = true;
    line.split(/(\s+)/).forEach(function (tok) {
      if (/^\s+$/.test(tok) || tok === "") { out += tok; return; }
      var e = esc(tok);
      if (first) { out += span("m-cmd", e); first = tok === "sudo"; return; }
      if (/^-/.test(tok)) out += span("m-flag", e);
      else if (/^["'].*["']$/.test(tok) || /^\[.*\]$/.test(tok)) out += span("m-str", e);
      else if (tok === "|" || tok === "&&" || tok === ";") { out += span("m-punc", e); first = true; return; }
      else out += e;
    });
    return out;
  }

  // Färgning inom en vanlig rad.
  function inline(s) {
    var e = esc(s);
    e = e.replace(/`([^`]+)`/g, function (m) { return span("m-code", m); });
    e = e.replace(/\[\[KB-\d+\]\]/g, function (m) { return span("m-kb", m); });
    e = e.replace(/(!?\[)([^\]]*)(\]\()([^)\s]*)(\))/g, function (m, a, b, c, d, f) {
      return span("m-punc", a) + span("m-str", b) + span("m-punc", c) + span("m-link", d) + span("m-punc", f);
    });
    e = e.replace(/\*\*([^*]+)\*\*/g, function (m) { return span("m-b", m); });
    e = e.replace(/(^|[^*])\*([^*\s][^*]*)\*/g, function (m, p, t) { return p + span("m-i", "*" + t + "*"); });
    return e;
  }

  function highlight(text) {
    var inFence = false, out = [];
    text.split("\n").forEach(function (line) {
      var f = line.match(/^(\s*)(```|~~~)(.*)$/);
      if (f) {
        out.push(span("m-fence", esc(f[1] + f[2])) + (f[3] ? span("m-lang", esc(f[3])) : ""));
        inFence = !inFence;
        return;
      }
      if (inFence) { out.push(codeLine(line)); return; }
      if (/^#{1,6}\s/.test(line)) { out.push(span("m-h", esc(line))); return; }
      if (/^>\s?/.test(line)) { out.push(span("m-quote", inline(line))); return; }
      var li = line.match(/^(\s*)([-*+]|\d+\.)(\s.*)$/);
      if (li) { out.push(esc(li[1]) + span("m-list", esc(li[2])) + inline(li[3])); return; }
      out.push(inline(line));
    });
    // Ett extra radbryt så att sista raden alltid syns i lagret.
    return out.join("\n") + "\n";
  }

  function sync() {
    hl.innerHTML = highlight(ta.value);
    hl.scrollTop = ta.scrollTop;
  }
  ta.addEventListener("input", sync);
  ta.addEventListener("scroll", function () { hl.scrollTop = ta.scrollTop; });
  sync();

  // Tab skriver fyra mellanslag i stället för att lämna rutan.
  ta.addEventListener("keydown", function (e) {
    if (e.key === "Tab" && !e.shiftKey && !e.ctrlKey && !e.metaKey) {
      e.preventDefault();
      insertAtCursor("    ");
    }
  });

  function insertAtCursor(text) {
    ta.focus();
    var s = ta.selectionStart, en = ta.selectionEnd;
    ta.setRangeText(text, s, en, "end");
    ta.dispatchEvent(new Event("input", { bubbles: true }));
  }

  // ---------- Bilder: klistra in, dra in, infoga ----------
  var form = ta.closest("form");
  var m = form.getAttribute("action").match(/^\/a\/(\d+)\//);
  var articleId = m ? m[1] : "";
  var list = document.getElementById("filelist");

  function addRow(f) {
    var li = document.createElement("li");
    li.dataset.url = f.url;
    li.dataset.name = f.name;
    var img = document.createElement("img"); img.src = f.url; img.alt = "";
    var n = document.createElement("span"); n.className = "fname"; n.textContent = f.name;
    var c = document.createElement("span"); c.className = "code"; c.textContent = f.code;
    var b = document.createElement("button"); b.type = "button"; b.className = "link insert"; b.textContent = "Insert";
    li.append(img, n, c, b);
    list.appendChild(li);
  }

  function mdFor(name, url) { return "![" + name.replace(/[\[\]]/g, "") + "](" + url + ")"; }

  function upload(file) {
    var fd = new FormData();
    fd.append("article", articleId);
    fd.append("file", file, file.name || "bild.png");
    var marker = "![Uploading " + (file.name || "bild") + "…]()";
    insertAtCursor(marker);
    return fetch("/files", { method: "POST", body: fd, credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.json() : r.text().then(function (t) { throw new Error(t); }); })
      .then(function (f) {
        ta.value = ta.value.replace(marker, mdFor(f.name, f.url));
        ta.dispatchEvent(new Event("input", { bubbles: true }));
        addRow(f);
      })
      .catch(function (err) {
        ta.value = ta.value.replace(marker, "");
        ta.dispatchEvent(new Event("input", { bubbles: true }));
        alert("Upload failed: " + err.message);
      });
  }

  function imagesFrom(items) {
    return Array.prototype.filter.call(items || [], function (f) { return f.type && f.type.indexOf("image/") === 0; });
  }

  ta.addEventListener("paste", function (e) {
    var files = imagesFrom(e.clipboardData && e.clipboardData.files);
    if (!files.length) return;
    e.preventDefault();
    files.forEach(upload);
  });

  var wrap = ta.parentElement;
  ["dragenter", "dragover"].forEach(function (ev) {
    ta.addEventListener(ev, function (e) {
      if (e.dataTransfer && Array.prototype.indexOf.call(e.dataTransfer.types, "Files") >= 0) {
        e.preventDefault();
        wrap.classList.add("drop");
      }
    });
  });
  ta.addEventListener("dragleave", function () { wrap.classList.remove("drop"); });
  ta.addEventListener("drop", function (e) {
    wrap.classList.remove("drop");
    var files = imagesFrom(e.dataTransfer && e.dataTransfer.files);
    if (!files.length) return;
    e.preventDefault();
    files.forEach(upload);
  });

  list.addEventListener("click", function (e) {
    var b = e.target.closest(".insert");
    if (!b) return;
    var li = b.closest("li");
    insertAtCursor(mdFor(li.dataset.name, li.dataset.url));
  });
})();
