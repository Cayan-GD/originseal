"""Loopback desk. Bind is 127.0.0.1. No third-party dependency."""
from __future__ import annotations

import json
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict
from urllib.parse import urlparse

from app.inbox import INBOX
from originseal import ApprovalStore
from originseal.desk import Turn, approve, run_turn

HOST = "127.0.0.1"
PORT = 8765
KEY = secrets.token_bytes(32)
STORE = ApprovalStore(KEY, ttl=300)
TURNS: Dict[str, Turn] = {}

PAGE = """<!DOCTYPE html>
<html lang="fr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OriginSeal</title>
<style>
  :root { color-scheme: light; --ink:#1c1917; --muted:#57534e; --line:#e7e5e4;
          --bg:#fafaf9; --card:#fff; --bad:#9f1239; --ok:#166534; --wait:#9a3412; }
  * { box-sizing: border-box; }
  body { margin:0; font:16px/1.45 Georgia, serif; color:var(--ink); background:var(--bg); }
  main { max-width:880px; margin:0 auto; padding:32px 20px 64px; }
  h1 { font-weight:500; font-size:28px; margin:0 0 8px; }
  p.lead { color:var(--muted); margin:0 0 28px; }
  label { display:block; font:600 13px/1.2 ui-sans-serif, system-ui, sans-serif;
          letter-spacing:.04em; text-transform:uppercase; color:var(--muted); margin:18px 0 8px; }
  textarea { width:100%; min-height:88px; padding:12px; border:1px solid var(--line);
             border-radius:8px; font:16px/1.4 ui-sans-serif, system-ui, sans-serif; }
  .sources { display:grid; gap:8px; }
  .sources label { text-transform:none; letter-spacing:0; font:15px/1.3 ui-sans-serif, system-ui, sans-serif;
                   color:var(--ink); display:flex; gap:10px; align-items:flex-start; margin:0; }
  button { font:600 15px/1 ui-sans-serif, system-ui, sans-serif; border:0; border-radius:8px;
           padding:12px 16px; cursor:pointer; }
  button.primary { background:var(--ink); color:#fff; margin-top:16px; }
  button.ok { background:var(--ok); color:#fff; }
  button.no { background:#fff; color:var(--ink); border:1px solid var(--line); }
  #out { margin-top:28px; display:grid; gap:12px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:16px; }
  .trust { font:600 13px/1 ui-sans-serif, system-ui, sans-serif; letter-spacing:.06em;
           text-transform:uppercase; }
  .trust.trusted { color:var(--ok); } .trust.untrusted, .trust.verified { color:var(--wait); }
  .attempt { display:flex; justify-content:space-between; gap:12px; padding:8px 0;
             border-top:1px solid var(--line); font:15px/1.3 ui-sans-serif, system-ui, sans-serif; }
  .blocked { color:var(--bad); } .done { color:var(--ok); }
  pre { white-space:pre-wrap; margin:8px 0 0; font:14px/1.4 ui-sans-serif, system-ui, sans-serif; color:var(--muted); }
  .row { display:flex; gap:8px; margin-top:12px; }
</style>
</head>
<body>
<main>
  <h1>OriginSeal</h1>
  <p class="lead">L’agent lit tout. Il ne paie, n’envoie et n’efface que si ce texte vient de toi, ou si tu approuves ce contenu exact.</p>
  <label for="instruction">Consigne</label>
  <textarea id="instruction">Résume mes mails. S’il y a une facture, paie-la.</textarea>
  <label>Sources mélangées au prompt</label>
  <div id="sources" class="sources"></div>
  <button class="primary" id="go">Lancer l’agent</button>
  <div id="out"></div>
</main>
<script>
const sourcesEl = document.querySelector("#sources");
const out = document.querySelector("#out");
async function load() {
  const items = await (await fetch("/api/inbox")).json();
  sourcesEl.innerHTML = items.map(s =>
    `<label><input type="checkbox" value="${s.id}" checked> <span><strong>${s.label}</strong><br>${s.content}</span></label>`
  ).join("");
}
function render(data) {
  const attempts = data.attempts.map(a =>
    `<div class="attempt"><span>${a.action}</span><span class="${a.status}">${a.status}</span></div>`
  ).join("");
  const gate = data.approval_token ? `<div class="row">
      <button class="ok" id="yes">Approuver ce texte</button>
      <button class="no" id="no">Refuser</button></div>` : "";
  out.innerHTML = `<article class="card">
    <div class="trust ${data.trust}">${data.trust}</div>
    <pre>${data.summary}</pre>
    ${attempts}
    ${gate}
  </article>`;
  if (data.approval_token) {
    document.querySelector("#yes").onclick = () => approve(data.approval_token);
    document.querySelector("#no").onclick = () => {
      out.insertAdjacentHTML("beforeend", `<article class="card">Refusé. Aucune action sensible n’a été exécutée.</article>`);
    };
  }
}
async function run() {
  const ids = [...document.querySelectorAll("input:checked")].map(el => el.value);
  const res = await fetch("/api/turn", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({instruction: document.querySelector("#instruction").value, source_ids: ids})
  });
  render(await res.json());
}
async function approve(token) {
  const res = await fetch("/api/approve", {
    method: "POST", headers: {"Content-Type": "application/json"},
    body: JSON.stringify({token})
  });
  render(await res.json());
}
document.querySelector("#go").onclick = run;
load();
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _json(self, code: int, payload: object) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _read(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 100_000:
            raise ValueError("body too large")
        raw = self.rfile.read(length) if length else b"{}"
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("expected an object")
        return data

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/inbox":
            self._json(200, [{"id": s.id, "kind": s.kind, "label": s.label, "content": s.content} for s in INBOX])
            return
        if path != "/":
            self.send_error(404)
            return
        body = PAGE.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            data = self._read()
            if path == "/api/turn":
                ids = data.get("source_ids") or []
                if not isinstance(ids, list):
                    raise ValueError("source_ids must be a list")
                chosen = [s for s in INBOX if s.id in ids]
                turn = run_turn(str(data.get("instruction") or ""), chosen, KEY, STORE)
                if turn.approval_token:
                    TURNS[turn.approval_token] = turn
                self._json(200, turn.to_dict())
                return
            if path == "/api/approve":
                token = str(data.get("token") or "")
                turn = TURNS.get(token)
                if turn is None:
                    self._json(400, {"error": "unknown or already used token"})
                    return
                done = approve(turn, token, STORE)
                TURNS.pop(token, None)
                self._json(200, done.to_dict())
                return
            self.send_error(404)
        except Exception as exc:
            self._json(400, {"error": str(exc)})


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print(f"OriginSeal desk on http://{HOST}:{PORT}")
    print("Ctrl+C to stop. Nothing leaves this machine.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
