#!/usr/bin/env python3
"""Token proxy in front of signal-cli-rest-api (which has no auth and listens on every interface; the chart's
NetworkPolicy leaves only this proxy's port reachable). Stdlib only.

Tokens: $TOKENS_FILE (Secret from values proxy.tokens, or proxy.tokensSecret), JSON
{"<sha256 hex of the token>": rule}, re-read on every request. Rule:
  {"name": "claude", "number": "+48...", "recipients": ["+48...", "group.<id>"], "allow": [...]}
  allow (default send, react, receive), each only for <number>:
    send     POST /v2/send                         sender <number>, every recipient in recipients
    react    POST|DELETE /v1/reactions/<number>    recipient in recipients
    delete   DELETE /v1/remote-delete/<number>     delete for everyone, recipient in recipients (not default)
    receive  GET /v1/receive/<number>              websocket: ALL incoming messages of the account (router mode: see below)
    read     GET /v1/contacts/<number>, GET /v1/groups/<number>[/<group id>]
    groups   POST /v1/groups/<number>/<group id>/join|quit, for group ids in recipients
    attachments  GET /v1/attachments/<id>          router mode: only files of messages queued for this rule
                                                   (until acknowledged); otherwise needs receive too (not default)
    agents   /v1/agents/...                        agent bus, router mode only (see below; not default)
    alertmanager  POST /v1/alertmanager              Alertmanager webhook JSON (not default): firing alerts as one
                                                   styled message from <number> to every recipient: "🔴 **title**"
                                                   (annotation title, else the alertname as words: DiskFull → Disk full), then per
                                                   alert its summary and, in italics, its description (<= 20 alerts
                                                   per message). Router mode remembers the messages
                                                   ($QUEUE_DIR/<name>.alerts.json, 30 days): a resolved alert gets 🟢
                                                   by editing the message (Signal: within 24 h, 10 edits), else a ✅
                                                   reaction once all of it is resolved; alerts already shown in the
                                                   last 20 h are not sent again (Alertmanager's repeat is the
                                                   reminder). A 👍 from a number in the rule's "owners" (none: no acks) on such a message acks its
                                                   alerts: no more reminders until they resolve (the same alert firing again
                                                   within 1 h of resolving stays acked), the bot reacts 🔕
                                                   (removing the 👍 undoes both). Without router mode: firing ones sent, resolved ones
                                                   as one 🟢 message. An alert with annotation "icon" is a note: sent once
                                                   with that icon, never edited, acked or reminded of.
                                                   Owners' commands there (router mode + agent bus; ALARM_HELP):
                                                   🔍/🚀/🥧 on an alert, quote + text, /i start a Claude/agy/pi
                                                   session (frame "start") on the first online PC of the rule's
                                                   "start_on" (else any online drikbot PC); /<n> sends to session n;
                                                   the prompt carries the alerts (asked-about, other open, acked).
                                                   ⏳ on the trigger, ✉️ when the PC reports (POST
                                                   /v1/agents/status). /l, /h answered here. The sessions answer in
                                                   their PC's own chat: this number never sees them.
  A group is a recipient like a number ("group.<id>", as /v1/groups lists it).
  {"name": "admin", "admin": true}  everything
Router mode ($QUEUE_DIR set; otherwise receive is piped as above): the proxy keeps one websocket to rest-api per number
with a receive rule (rescanned every 60 s; rest-api only fetches from Signal while one is attached) and routes each
message by conversation (group.<id> or sender number) to every rule whose recipients contain it (admin: all). Per rule
$QUEUE_DIR/<name>.jsonl keeps {"id", "t", "msg"} lines (7 days), so a client sees only its own conversations and
misses nothing while offline. GET /v1/receive/<number>[?after=<id>] (websocket) streams new messages, each the original
frame plus a top-level "id"; with after=<id> it first drops entries <= id (acknowledged) and replays the newer ones,
without it nothing old is sent. When a message from a number is queued while the rule has no client, one notice per
offline period goes to that conversation ("<label or name> is offline"; optional rule field "label").
Agent bus (router mode, allow "agents"; admin too): coding-agent sessions on different PCs (one token per PC, PC name =
rule label, else name; keep labels unique) message each other. Every /v1/agents/ endpoint needs agents (else 403):
  PUT  /v1/agents/sessions  {"sessions": [{"id", "harness", "title", "cwd", "status"}]} replaces this PC's list (in
       memory, lost on restart: clients re-publish every few minutes). <= 64 sessions, body <= 64 KB, strings cut to
       id/harness/status 128, title 200, cwd 300. 200 {"numbers": {"<id>": n}}: every session gets a number
       shared by all PCs (lowest free; kept while the PC lists it; a freed number waits 30 min; a PC silent for a
       day frees all of its numbers; $QUEUE_DIR/agents-numbers.json), so the same n names the same session in
       every chat.
       Optional "list": the PC's /l text (<= 6000 chars, kept until the next one), shown by drik-alarms /l.
  GET  /v1/agents/sessions  200 {"pcs": [{"pc", "online", "updated", "list", "sessions"}]}: every agents rule that published
       in the last 10 min (older lists are dropped); online = that rule has a websocket client attached; each
       session carries its "n".
  POST /v1/agents/send      {"to": {"pc", "session"}, "from": {"session", "title"}, "text"} (text <= 16 KB) queues
       {"agent": {"from": {"pc", "session", "title"}, "to": {...}, "text", "id"}} for the rule whose PC name is to.pc
       (must have agents, else 404; its own PC is fine), like any routed message (ids, replay, live push; no offline
       notice). from.pc is the sender's PC name (set here, not by the client). 200 {"id", "online"}. 60 sends per
       10 min per sending rule, then 429. The target needs receive (websocket) to get them.
  POST /v1/agents/status    {"id", "emoji": "⏳"|"✉️"}: the PC that got a drik-alarms frame (id) reports it; the alert
       bot reacts so on the user's trigger. 204; 404 for unknown ids or another PC's frame. Frames from drik-alarms:
       {"agent": {"start": {"harness", "prompt"}, "from": {"pc": "drik-alarms", "user": true, ...}, "id"}} (new
       session) or the send shape with from.user (to an existing session).
  Errors: 400 bad JSON/fields, 404 unknown PC or endpoint, 405 wrong method, 413 too large, 503 not in router mode.
Account check ($ACCOUNT_CHECK seconds, 0/unset = off): every rule number's linked devices (GET /v1/devices/<number>, a call
to Signal's server: fails once the number is deregistered or this device unlinked). GET /metrics (no token):
signal_account_up{account} 1/0 and signal_account_devices{account}; account = a rule's "account" field for that number,
else its first rule name (sorted).
GET /v1/health and GET /metrics need no token (probes). Anything else: 403. Client sends "Authorization: Bearer <token>".
One request per connection (Connection: close upstream), so nothing unchecked can follow a checked request.
"""
import asyncio, base64, collections, hashlib, hmac, json, os, re, time, urllib.parse

UPSTREAM = ("127.0.0.1", int(os.environ.get("UPSTREAM_PORT", "8080")))
PORT = int(os.environ.get("PORT", "8081"))
TOKENS_FILE = os.environ.get("TOKENS_FILE", "/etc/signal-cli-proxy/tokens.json")
MAX_BODY = 64 << 20  # base64 attachments
QUEUE_DIR = os.environ.get("QUEUE_DIR")
ACCOUNT_CHECK = int(os.environ.get("ACCOUNT_CHECK") or 0)
KEEP = 7 * 86400
GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DROP = {"authorization", "connection", "keep-alive", "proxy-connection", "expect", "te", "trailer"}


def rule_for(token):
    if not token:
        return None
    try:
        rules = json.load(open(TOKENS_FILE))
    except (OSError, ValueError) as e:
        print("tokens file:", e, flush=True)
        return None
    h = hashlib.sha256(token.encode()).hexdigest()
    return next((r for k, r in rules.items() if hmac.compare_digest(k, h)), None)


DEFAULT_ALLOW = ("send", "react", "receive")


def allowed(method, path, body, rule):
    if rule.get("admin"):
        return True
    num, rcpt = rule.get("number"), set(rule.get("recipients") or [])
    allow = set(rule.get("allow") or DEFAULT_ALLOW)
    if method == "GET":
        if path == f"/v1/receive/{num}":
            return "receive" in allow
        parts = path.split("/")  # "", v1, groups|contacts, <num>[, <group id>]
        if len(parts) == 4 and parts[1:3] == ["v1", "attachments"]:
            return "attachments" in allow and (routed_attachment(rule["name"], parts[3]) if QUEUE_DIR else "receive" in allow)
        return "read" in allow and parts[1:4] in (["v1", "contacts", num], ["v1", "groups", num]) and len(parts) <= 5
    if method == "POST" and "groups" in allow:
        parts = path.split("/")
        if len(parts) == 6 and parts[1:4] == ["v1", "groups", num] and parts[5] in ("join", "quit"):
            return parts[4].startswith("group.") and parts[4] in rcpt
    try:
        b = json.loads(body or b"{}")
    except ValueError:
        return False
    if not isinstance(b, dict):
        return False
    if method == "POST" and path == "/v2/send":
        r = b.get("recipients")
        return "send" in allow and b.get("number") == num and isinstance(r, list) and bool(r) and set(r) <= rcpt
    if method in ("POST", "DELETE") and path == f"/v1/reactions/{num}":
        return "react" in allow and b.get("recipient") in rcpt
    if method == "DELETE" and path == f"/v1/remote-delete/{num}":
        return "delete" in allow and b.get("recipient") in rcpt
    return False


ALERT_REPEAT = 20 * 3600  # an alert shown more recently is not sent again
EDIT_WINDOW = 23 * 3600 + 50 * 60  # Signal accepts edits for 24 h after sending, 10 per message
MAX_EDITS = 10
ACK_GRACE = 3600  # an acked alert that fires again this soon after resolving (restart blip) stays acked


def alert_record(a):
    ann, lab = a.get("annotations") or {}, a.get("labels") or {}
    name = str(lab.get("alertname") or "?")
    words = re.split(r"(?<=[a-z])(?=[A-Z])", name)
    title = str(ann.get("title") or " ".join(words[:1] + [w.lower() for w in words[1:]]))
    return title, [str(ann.get("summary") or name), str(ann.get("description") or "")]


def alert_text(m):
    fps, done = list(m["alerts"]), set(m["done"])
    blocks = [(("🟢 " if fp in done else "🔴 ") if len(fps) > 1 else "") + s + (f"\n*{d}*" if d else "")
              for fp in fps for s, d in [m["alerts"][fp]]]
    sep = "\n\n" if any(d for _, d in m["alerts"].values()) else "\n"
    return f"{m.get('icon') or ('🟢' if done >= set(fps) else '🔴')} **{m['title']}**\n" + sep.join(blocks)


def alert_state(rule):
    path = os.path.join(QUEUE_DIR, f"{urllib.parse.quote(rule['name'], safe='')}.alerts.json")
    now = time.time()
    try:
        st = json.load(open(path))
        msgs, acked, gone = st["msgs"], st["acked"], st.get("gone", {})
        if not isinstance(msgs, list) or not isinstance(acked, dict) or not isinstance(gone, dict):
            raise ValueError
    except (OSError, ValueError, TypeError, KeyError):  # missing, or the old format
        msgs, acked, gone = [], {}, {}
    expired = {k for k, v in gone.items() if now - v >= ACK_GRACE}  # resolved for good: the ack ends
    acked = {k: v for k, v in acked.items() if now - v < 60 * 86400 and k not in expired}
    return path, {"msgs": [m for m in msgs if now - m["sent"] < 30 * 86400], "acked": acked,
                  "gone": {k: v for k, v in gone.items() if k in acked and k not in expired}}


def save_alert_state(path, st):
    with open(path + ".tmp", "w") as f:
        json.dump(st, f)
    os.replace(path + ".tmp", path)


async def upstream_call(method, path, obj):
    """(status, JSON body or None) of one request to rest-api."""
    data = b"" if obj is None else json.dumps(obj).encode()
    ur, uw = await asyncio.open_connection(*UPSTREAM)
    uw.write(f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nConnection: close\r\n"
             f"Content-Length: {len(data)}\r\n\r\n".encode() + data)
    await uw.drain()
    head, _, body = (await asyncio.wait_for(ur.read(), 60)).partition(b"\r\n\r\n")
    uw.close()
    m = re.search(rb"[\[{].*[\]}]", body, re.S)
    try:
        return int(head.split(b" ")[1]), json.loads(m[0]) if m else None
    except (IndexError, ValueError):
        return 502, None


async def alert_send(rule, m, edit=False):
    body = {"number": rule["number"], "recipients": rule["recipients"], "message": alert_text(m), "text_mode": "styled"}
    if edit:
        body["edit_timestamp"] = m["ts"]
    return await upstream_call("POST", "/v2/send", body)


async def alert_resolved(rule, m, now):
    """Show the newly resolved alerts of a sent message: edit it if Signal still allows, else ✅ when all are done."""
    if now - m["sent"] < EDIT_WINDOW and m.get("edits", 0) < MAX_EDITS:
        m["edits"] = m.get("edits", 0) + 1
        return (await alert_send(rule, m, edit=True))[0] < 300
    if set(m["done"]) >= set(m["alerts"]):
        num = rule["number"]
        for r in rule["recipients"]:
            body = {"reaction": "✅", "recipient": r, "target_author": num, "timestamp": m["ts"]}
            if (await upstream_call("POST", f"/v1/reactions/{num}", body))[0] >= 300:
                return False
    return True


async def alertmanager(rule, d):
    alerts = d.get("alerts")
    if not isinstance(alerts, list) or not alerts or not all(isinstance(a, dict) for a in alerts):
        return 400
    is_note = lambda a: isinstance(a.get("annotations"), dict) and a["annotations"].get("icon")
    for a in alerts:
        if is_note(a) and a.get("status") == "firing":
            title, rec = alert_record(a)
            if (await alert_send(rule, {"title": title, "alerts": {"0": rec}, "done": [],
                                        "icon": str(a["annotations"]["icon"])}))[0] >= 300:
                return 502
    alerts = [a for a in alerts if not is_note(a)]
    if not alerts:
        return 200
    firing = [a for a in alerts if a.get("status") == "firing"]
    if not QUEUE_DIR:
        show = firing or alerts
        for i in range(0, len(show), 20):
            recs = [alert_record(a) for a in show[i:i + 20]]
            m = {"title": recs[0][0], "alerts": {str(k): r for k, (_, r) in enumerate(recs)},
                 "done": [] if firing else [str(k) for k in range(len(recs))]}
            if (await alert_send(rule, m))[0] >= 300:
                return 502
        return 200
    async with ALERTS_LOCK:
        path, st = alert_state(rule)
        now, key = int(time.time()), str(d.get("groupKey"))
        status = {str(a.get("fingerprint")): a.get("status") for a in alerts}
        for m in st["msgs"]:
            newly = [fp for fp in m["alerts"] if m["group"] == key and status.get(fp) == "resolved" and fp not in m["done"]]
            if newly:
                m["done"] += newly
                if not await alert_resolved(rule, m, now):
                    return 502
        st["msgs"] = [m for m in st["msgs"] if not set(m["done"]) >= set(m["alerts"])]
        for fp, s in status.items():
            if s == "firing":
                st["gone"].pop(fp, None)
            elif fp in st["acked"]:
                st["gone"].setdefault(fp, now)
        shown = {fp for m in st["msgs"] if m["group"] == key and now - m["sent"] < ALERT_REPEAT for fp in m["alerts"]}
        new = [a for a in firing if str(a.get("fingerprint")) not in st["acked"] and str(a.get("fingerprint")) not in shown]
        for i in range(0, len(new), 20):
            recs = [(str(a.get("fingerprint")), *alert_record(a)) for a in new[i:i + 20]]
            m = {"group": key, "sent": now, "edits": 0, "title": recs[0][1], "alerts": {fp: r for fp, _, r in recs}, "done": []}
            code, resp = await alert_send(rule, m)
            if code >= 300:
                return 502
            if isinstance(resp, list):
                resp = resp[0] if resp else None
            ts = str((resp or {}).get("timestamp", ""))
            if ts.isdigit():
                m["ts"] = int(ts)
                st["msgs"].append(m)
        save_alert_state(path, st)
    return 200


async def alert_ack(number, conv, source, ts, remove):
    """👍 by an owner on an alert message (un)acks its alerts in every alertmanager rule of this number and conversation."""
    async with ALERTS_LOCK:
        for rule in rules():
            if rule.get("number") != number or "alertmanager" not in (rule.get("allow") or ()) \
                    or conv not in (rule.get("recipients") or ()) or source not in (rule.get("owners") or ()):
                continue
            path, st = alert_state(rule)
            for m in st["msgs"]:
                if m.get("ts") == ts:
                    for fp in set(m["alerts"]) - set(m["done"]):
                        if remove:
                            st["acked"].pop(fp, None)
                            st["gone"].pop(fp, None)
                        else:
                            st["acked"][fp] = int(time.time())
                    save_alert_state(path, st)
                    for r in rule["recipients"]:  # 🔕 from the bot shows the ack was taken
                        body = {"reaction": "🔕", "recipient": r, "target_author": number, "timestamp": ts}
                        if (await upstream_call("DELETE" if remove else "POST", f"/v1/reactions/{number}", body))[0] >= 300:
                            print(f"ack reaction failed for {ts}", flush=True)


ALARM_HARNESS = {"\U0001F50D": "claude", "\U0001F680": "agy", "\U0001F967": "pi"}  # 🔍 🚀 🥧
ALARM_HELP = """**drik-alarms**: alerts from the homelab monitoring. Sessions answer in their PC's group, never here.
👍 on an alert: ack it (no reminders until it resolves; the same alert back within 1 h stays acked)
🔍 / 🚀 / 🥧 on an alert: a new Claude / agy / pi session looks into it and the other open alerts
quote an alert + text: a new Claude session with your text (begin with `agy:` or `pi:` for those)
quote an alert + `/3 text`: to session 3, with that alert
`/i [agy:|pi:] [text]`: a new session for all open alerts
`/3 text`: to session 3, with all open alerts
`/l`: sessions on every PC (the same numbers as everywhere)
`/h`: this help"""
pending = {}  # agent frame id -> where its ⏳/✉️ goes: {"pc", "number", "conv", "author", "ts", "t"}


def alarm_rule(number, conv, source):
    """The alertmanager rule whose bot number and conversation these are, if source is one of its owners."""
    return next((r for r in rules() if r.get("number") == number and "alertmanager" in (r.get("allow") or ())
                 and conv in (r.get("recipients") or ()) and source in (r.get("owners") or ())), None)


def alarm_context(st, focus=None):
    """The alerts for the session: the asked-about message first, then the other open ones, acked ones as known."""
    def line(m, fp):
        s, d = m["alerts"][fp]
        return f"- {m['title']}: {s}" + (f" ({d})" if d else "")
    asked = [line(m, fp) + (" [resolved]" if fp in m["done"] else " [acked by the user]" if fp in st["acked"] else "")
             for m in [focus] if m for fp in m["alerts"]]
    rest = [(m, fp) for m in st["msgs"] if m is not focus for fp in m["alerts"] if fp not in m["done"]]
    parts = [("Asked about:\n" if asked else "") + "\n".join(asked),
             ("Other open alerts:\n" if focus else "Open alerts:\n") + "\n".join(line(m, fp) for m, fp in rest if fp not in st["acked"]),
             "Acked by the user (known, still firing):\n" + "\n".join(line(m, fp) for m, fp in rest if fp in st["acked"])]
    return "\n\n".join(p for p in parts if not p.endswith(":\n")) or "No open alerts right now."


def alarm_prompt(text, st, focus=None):
    p = (f"[From drik-alarms] {text or 'Look into these alerts.'}\n\nHomelab alert triage: read docs/alert-triage.md "
         "in the drik-homelab repo first and follow it (live systems read-only; fixes only as a PR, never merged).\n\n" + alarm_context(st, focus))
    return p.encode()[:AGENT_TEXT].decode(errors="ignore")


def start_pc(rule):
    """Where a new session starts: the first online PC in the rule's start_on, else any online one (PCs that run
    drikbot: they publish sessions); nobody online: the first of start_on (it gets it when it reconnects)."""
    pcs = {pc_of(r): r for r in rules() if has_agents(r) and r["name"] in published}
    order = [p for p in rule.get("start_on") or [] if p in pcs] + sorted(p for p in pcs if p not in (rule.get("start_on") or []))
    online = [p for p in order if clients.get(pcs[p]["name"])]
    first = next((r for r in rules() for p in (rule.get("start_on") or [])[:1] if has_agents(r) and pc_of(r) == p), None)
    return pcs[online[0]] if online else first or (pcs[order[0]] if order else None)


async def alarm_say(rule, conv, text, quote=None):
    body = {"number": rule["number"], "recipients": [conv], "message": text, "text_mode": "styled"}
    if quote:
        body.update(quote_timestamp=quote[1], quote_author=quote[0])
    return await upstream_call("POST", "/v2/send", body)


async def alarm_react(number, conv, author, ts, emoji):
    body = {"reaction": emoji, "recipient": conv, "target_author": author, "timestamp": ts}
    if (await upstream_call("POST", f"/v1/reactions/{number}", body))[0] >= 300:
        print(f"alarm reaction failed for {ts}", flush=True)


async def alarm_frame(rule, conv, target, frame, status_on):
    """Queue an agent frame (start / message) for target's PC; ⏳ on status_on (author, ts) until drikbot reports."""
    eid = new_id()
    pending[eid] = {"pc": pc_of(target), "number": rule["number"], "conv": conv, "author": status_on[0],
                    "ts": status_on[1], "t": time.time()}
    for k in [k for k, v in pending.items() if time.time() - v["t"] > 86400]:
        del pending[k]
    enqueue(target, None, None, {"agent": {**frame, "id": eid}}, eid)
    await alarm_react(rule["number"], conv, *status_on, "⏳")


def alarm_list():
    out = []
    for p in agent_list():
        rows = p.get("list") or "\n".join(f"{x.get('n')}. {x['title']}" for x in p["sessions"]) or "none running"
        out.append(f"**{p['pc']}**" + ("" if p["online"] else " (offline)") + "\n" + rows)
    return "\n\n".join(out) or "No PC has published its sessions in the last 10 min."


async def alarm_command(rule, env):
    """The owner in drik-alarms: 🔍/🚀/🥧 on an alert, quote + text, /i, /<n>, /l, /h (ALARM_HELP)."""
    dm, number, conv = env["dataMessage"], rule["number"], conversation(env)
    me, my_ts = env.get("sourceNumber"), env.get("timestamp")
    r, quote, text = dm.get("reaction"), dm.get("quote") or {}, (dm.get("message") or "").strip()
    async with ALERTS_LOCK:
        st = alert_state(rule)[1]
    by_ts = {m.get("ts"): m for m in st["msgs"]}
    user = {"pc": "drik-alarms", "session": "", "title": "the user via drik-alarms", "user": True}
    if r:
        h = next((h for e, h in ALARM_HARNESS.items() if str(r.get("emoji", "")).startswith(e)), None)
        focus = by_ts.get(r.get("targetSentTimestamp"))
        if not h or not focus or r.get("isRemove") or (r.get("targetAuthorNumber") or r.get("targetAuthor")) != number:
            return
        target = start_pc(rule)
        if not target:
            return await alarm_say(rule, conv, "Not started: no PC runs drikbot.", (number, focus["ts"]))
        return await alarm_frame(rule, conv, target, {"start": {"harness": h, "prompt": alarm_prompt("", st, focus)},
                                                      "from": user}, (number, focus["ts"]))
    focus = by_ts.get(quote.get("id"))
    n = re.match(r"/(\d+)\b\s*(.*)$", text, re.S)
    if n:
        k = next((k for k, v in numbers_state()["n"].items() if v == int(n[1])), None)
        target = k and next((r for r in rules() if has_agents(r) and pc_of(r) == k.rpartition("/")[0]), None)
        if not target:
            return await alarm_say(rule, conv, f"No session {n[1]}. `/l` lists them.", (me, my_ts))
        return await alarm_frame(rule, conv, target, {"from": user, "to": {"pc": pc_of(target), "session": k.rpartition("/")[2]},
                                                      "text": alarm_prompt(n[2].strip(), st, focus)}, (me, my_ts))
    if re.match(r"/(l|list)\b", text, re.I):
        return await alarm_say(rule, conv, alarm_list(), (me, my_ts))
    i = re.match(r"/i\b\s*(?:(claude|agy|pi):\s*)?(.*)$", text, re.S | re.I)
    q = focus and not text.startswith("/") and re.match(r"(?:(claude|agy|pi):\s*)?(.*)$", text, re.S | re.I)
    if (i or q) and text:
        target = start_pc(rule)
        if not target:
            return await alarm_say(rule, conv, "Not started: no PC runs drikbot.", (me, my_ts))
        m = i or q
        return await alarm_frame(rule, conv, target, {"start": {"harness": (m[1] or "claude").lower(),
                                                                "prompt": alarm_prompt(m[2].strip(), st, None if i else focus)},
                                                      "from": user}, (me, my_ts))
    if text:
        await alarm_say(rule, conv, ALARM_HELP, (me, my_ts))


def rules():
    try:
        return list(json.load(open(TOKENS_FILE)).values())
    except (OSError, ValueError) as e:
        print("tokens file:", e, flush=True)
        return []


accounts = {}  # account name -> (up, devices)


def account_names():
    out = {}
    for r in sorted(rules(), key=lambda r: str(r.get("name"))):
        n = r.get("number")
        if n and not r.get("admin") and (r.get("account") or n not in out):
            out[n] = str(r.get("account") or r.get("name"))
    return out


async def check_accounts():
    while True:
        names = account_names()
        for n, name in names.items():
            try:
                code, devs = await upstream_call("GET", f"/v1/devices/{n}", None)
            except (OSError, asyncio.TimeoutError):
                code, devs = 502, None
            ok = code < 300 and isinstance(devs, list)
            if not ok:
                print(f"account check {name}: {code}", flush=True)
            accounts[name] = (int(ok), len(devs) if ok else 0)
        for k in set(accounts) - set(names.values()):
            accounts.pop(k)
        await asyncio.sleep(ACCOUNT_CHECK)


def metrics():
    esc = lambda a: a.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    out = []
    for i, metric in enumerate(("signal_account_up", "signal_account_devices")):
        out += [f"# TYPE {metric} gauge"] + [f'{metric}{{account="{esc(a)}"}} {v[i]}' for a, v in sorted(accounts.items())]
    return "\n".join(out) + "\n"


def can_receive(rule):
    return "receive" in (rule.get("allow") or DEFAULT_ALLOW)


# --- minimal websocket (RFC 6455) ---
def ws_send(w, data, op=1, mask=False):
    n, m = len(data), 128 if mask else 0
    head = bytes([128 | op]) + (bytes([m | n]) if n < 126 else bytes([m | 126]) + n.to_bytes(2, "big") if n < 65536
                                else bytes([m | 127]) + n.to_bytes(8, "big"))
    if mask:
        key = os.urandom(4)
        head += key
        data = bytes(c ^ key[i % 4] for i, c in enumerate(data))
    w.write(head + data)


async def ws_read(r, w, mask):
    """Next whole message (bytes, fragments joined); answers ping, None on close. mask: we are the client."""
    msg = b""
    while True:
        b1, b2 = await r.readexactly(2)
        n = b2 & 127
        if n > 125:
            n = int.from_bytes(await r.readexactly(2 if n == 126 else 8), "big")
        if n > MAX_BODY:
            raise ValueError("websocket frame too large")
        key = await r.readexactly(4) if b2 & 128 else None
        data = await r.readexactly(n)
        if key:
            data = bytes(c ^ key[i % 4] for i, c in enumerate(data))
        op = b1 & 15
        if op == 8:
            ws_send(w, data[:2], 8, mask)
            return None
        if op == 9:
            ws_send(w, data, 10, mask)
        elif op < 8:
            msg += data
            if b1 & 128:
                return msg


# --- router ---
last_id = 0
clients = {}  # rule name -> set of asyncio.Queue of connected clients
notified = set()  # rule names whose current offline period already got a notice


def qfile(name):
    return os.path.join(QUEUE_DIR, urllib.parse.quote(name, safe="") + ".jsonl")


def load(name):
    try:
        lines = open(qfile(name)).read().splitlines()
    except OSError:
        return []
    out = []
    for l in lines:
        try:
            out.append(json.loads(l))
        except ValueError:
            pass
    return out


def ack(name, after):
    """Drop acknowledged and expired entries (atomic rewrite); returns the entries newer than after."""
    keep = [e for e in load(name) if e["id"] > after and e["t"] >= time.time() - KEEP]
    tmp = qfile(name) + ".tmp"
    with open(tmp, "w") as f:
        f.write("".join(json.dumps(e) + "\n" for e in keep))
    os.replace(tmp, qfile(name))
    return keep


def routed_attachment(name, aid):
    """An attachment of a message still in this rule's queue (only its own conversations)."""
    return any(a.get("id") == aid for e in load(name)
               for a in (((e["msg"].get("envelope") or {}).get("dataMessage") or {}).get("attachments") or []))


def conversation(env):
    gid = ((env.get("dataMessage") or {}).get("groupInfo") or {}).get("groupId")
    return "group." + base64.b64encode(gid.encode()).decode() if gid else env.get("sourceNumber") or env.get("source")


def route(number, msg):
    env = msg.get("envelope") if isinstance(msg, dict) else None
    conv = conversation(env) if isinstance(env, dict) else None
    if not conv:
        return
    r = (env.get("dataMessage") or {}).get("reaction")
    if isinstance(r, dict) and str(r.get("emoji", "")).startswith("👍") \
            and (r.get("targetAuthorNumber") or r.get("targetAuthor")) == number:
        spawn(alert_ack(number, conv, env.get("sourceNumber"), r.get("targetSentTimestamp"), bool(r.get("isRemove"))))
    elif isinstance(env.get("dataMessage"), dict) and (alarm := alarm_rule(number, conv, env.get("sourceNumber"))):
        spawn(alarm_command(alarm, env))
    for rule in rules():
        if rule.get("admin") or (rule.get("number") == number and can_receive(rule) and conv in (rule.get("recipients") or [])):
            enqueue(rule, number, conv, msg)


def new_id():
    global last_id
    last_id = max(time.time_ns() // 1000, last_id + 1)
    return last_id


def enqueue(rule, number, conv, msg, eid=None):
    name = rule["name"]
    e = {"id": eid or new_id(), "t": int(time.time()), "msg": msg}
    with open(qfile(name), "a") as f:
        f.write(json.dumps(e) + "\n")
    for q in clients.get(name, ()):
        q.put_nowait(e)
    env = msg.get("envelope")  # agent frames have none: no notice
    if isinstance(env, dict) and not clients.get(name) and name not in notified and "dataMessage" in env \
            and (env.get("sourceNumber") or env.get("source")):
        notified.add(name)
        spawn(notify(number, conv, rule.get("label") or name))


async def notify(number, conv, label):
    body = json.dumps({"number": number, "recipients": [conv],
                       "message": f"{label} is offline. Your message is queued and arrives when it reconnects."}).encode()
    try:
        ur, uw = await asyncio.open_connection(*UPSTREAM)
        uw.write(b"POST /v2/send HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nConnection: close\r\n"
                 + f"Content-Length: {len(body)}\r\n\r\n".encode() + body)
        await uw.drain()
        await asyncio.wait_for(ur.read(), 30)
        uw.close()
    except (OSError, asyncio.TimeoutError) as e:
        print(f"notify {label}: {e!r}", flush=True)


async def upstream_ws(number):
    """Keep one websocket to rest-api's receive for number, routing every frame; reconnect forever."""
    while True:
        uw = None
        try:
            ur, uw = await asyncio.open_connection(*UPSTREAM)
            uw.write(f"GET /v1/receive/{number} HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                     f"Sec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\nSec-WebSocket-Version: 13\r\n\r\n".encode())
            if b" 101 " not in (await ur.readuntil(b"\r\n\r\n")).split(b"\r\n")[0]:
                raise ConnectionError("no websocket upgrade")
            print(f"upstream connected {number}", flush=True)
            while (m := await ws_read(ur, uw, True)) is not None:
                try:
                    route(number, json.loads(m))
                except ValueError as e:
                    print(f"upstream frame: {e!r}", flush=True)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, ValueError, OSError) as e:
            print(f"upstream {number}: {e!r}", flush=True)
        if uw:
            uw.close()
        print(f"upstream disconnected {number}, retry in 5 s", flush=True)
        await asyncio.sleep(5)


ALERTS_LOCK = asyncio.Lock()  # webhooks and 👍 both rewrite the alerts state
TASKS = set()  # asyncio keeps only weak refs to tasks: an unreferenced idle task gets garbage-collected


def spawn(coro):
    t = asyncio.create_task(coro)
    TASKS.add(t)
    t.add_done_callback(TASKS.discard)
    return t


async def watch():
    ups = {}  # number -> its upstream_ws task; a dead one is restarted
    while True:
        for r in rules():
            n = r.get("number")
            if n and not r.get("admin") and can_receive(r) and (n not in ups or ups[n].done()):
                ups[n] = spawn(upstream_ws(n))
        await asyncio.sleep(60)


async def serve_client(cr, cw, name, key, after):
    cw.write(("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
              + base64.b64encode(hashlib.sha1((key + GUID).encode()).digest()).decode() + "\r\n\r\n").encode())
    q = asyncio.Queue()  # registered before the replay is read, so nothing falls in between
    clients.setdefault(name, set()).add(q)
    notified.discard(name)

    async def reader():
        try:
            while await ws_read(cr, cw, False) is not None:
                pass
        except (asyncio.IncompleteReadError, ValueError, OSError):
            pass
        q.put_nowait(None)

    task = asyncio.create_task(reader())
    try:
        for e in (ack(name, after) if after is not None else []):
            q.put_nowait(e)
        while (e := await q.get()) is not None:
            ws_send(cw, json.dumps({**e["msg"], "id": e["id"]}).encode())
            await cw.drain()
    finally:
        task.cancel()
        clients[name].discard(q)


# --- agent bus ---
AGENT_BODY, AGENT_TEXT, AGENT_TTL, AGENT_SESSIONS = 64 << 10, 16 << 10, 600, 64
SESSION_CAPS = {"id": 128, "harness": 128, "title": 200, "cwd": 300, "status": 128}
LIST_CAP = 6000  # the PC's /l text (drik-alarms shows it)
RATE, RATE_WINDOW = 60, 600  # sends per window (s) per sending rule
published = {}  # rule name -> {"updated": epoch, "sessions": [...]}
sends = {}  # rule name -> deque of send times


class TooLarge(Exception):
    pass


def has_agents(rule):
    return bool(rule.get("admin")) or "agents" in (rule.get("allow") or DEFAULT_ALLOW)


def pc_of(rule):
    return rule.get("label") or rule["name"]


def text_field(d, key, n):
    """d[key] as a string cut to n characters (missing/null: ""); anything else is a 400."""
    v = d.get(key)
    if v is None:
        return ""
    if not isinstance(v, str):
        raise ValueError(key)
    return v[:n]


NUMBER_REUSE, NUMBER_PC_GONE = 1800, 86400  # a freed number waits; a PC silent this long frees its numbers


def numbers_state():
    try:
        st = json.load(open(os.path.join(QUEUE_DIR, "agents-numbers.json")))
        if not all(isinstance(st.get(k), dict) for k in ("n", "freed", "seen")):
            raise ValueError
        return st
    except (OSError, ValueError, AttributeError, TypeError):  # TypeError: no QUEUE_DIR
        return {"n": {}, "freed": {}, "seen": {}}


def number_sessions(pc, ids):
    """Shared numbers for this PC's sessions (pc/id -> n): ids kept, the PC's others freed, new ones get the lowest
    number nobody holds or freed in the last NUMBER_REUSE s. {id: n}."""
    st, now = numbers_state(), int(time.time())
    st["seen"][pc] = now
    gone = {p for p, t in st["seen"].items() if now - t > NUMBER_PC_GONE}
    live = {f"{pc}/{i}" for i in ids}
    for k, n in list(st["n"].items()):
        if (k.startswith(pc + "/") and k not in live) or k.rpartition("/")[0] in gone:
            del st["n"][k]
            st["freed"][str(n)] = now
    st["seen"] = {p: t for p, t in st["seen"].items() if p not in gone}
    st["freed"] = {n: t for n, t in st["freed"].items() if now - t < NUMBER_REUSE}
    used = set(st["n"].values()) | {int(n) for n in st["freed"]}
    for i in ids:
        if f"{pc}/{i}" not in st["n"]:
            n = next(n for n in range(1, len(used) + 2) if n not in used)
            st["n"][f"{pc}/{i}"] = n
            used.add(n)
    path = os.path.join(QUEUE_DIR, "agents-numbers.json")
    with open(path + ".tmp", "w") as f:
        json.dump(st, f)
    os.replace(path + ".tmp", path)
    return {i: st["n"][f"{pc}/{i}"] for i in ids}


def agent_list():
    old = time.time() - AGENT_TTL
    for n in [n for n, p in published.items() if p["updated"] < old]:
        del published[n]
    nums = numbers_state()["n"]
    return sorted(({"pc": pc_of(r), "online": bool(clients.get(r["name"])), **published[r["name"]],
                    "sessions": [{**x, "n": nums.get(f"{pc_of(r)}/{x['id']}")} for x in published[r["name"]]["sessions"]]}
                   for r in rules() if has_agents(r) and r["name"] in published), key=lambda p: p["pc"])


def agents(method, path, body, rule):
    """/v1/agents/... for an authenticated rule: (code, reason, JSON body or None)."""
    if not has_agents(rule):
        return 403, "Forbidden", None
    if not QUEUE_DIR:
        return 503, "Service Unavailable", None
    what = path[len("/v1/agents/"):]
    if what not in ("sessions", "send", "status"):
        return 404, "Not Found", None
    if (what, method) not in (("sessions", "GET"), ("sessions", "PUT"), ("send", "POST"), ("status", "POST")):
        return 405, "Method Not Allowed", None
    if method == "GET":
        return 200, "OK", {"pcs": agent_list()}
    name = rule["name"]
    try:
        b = json.loads(body)
        if not isinstance(b, dict):
            raise ValueError("body")
        if what == "status":
            p, emoji = pending.get(b.get("id")), b.get("emoji")
            if emoji not in ("⏳", "✉️"):
                raise ValueError("emoji")
            if not p or p["pc"] != pc_of(rule):
                return 404, "Not Found", None
            spawn(alarm_react(p["number"], p["conv"], p["author"], p["ts"], emoji))
            return 204, "No Content", None
        if what == "sessions":
            ss = b.get("sessions")
            if not isinstance(ss, list) or not all(isinstance(x, dict) for x in ss):
                raise ValueError("sessions")
            if len(ss) > AGENT_SESSIONS:
                raise TooLarge("sessions")
            lst = b.get("list", (published.get(name) or {}).get("list", ""))
            if not isinstance(lst, str):
                raise ValueError("list")
            published[name] = {"updated": int(time.time()), "list": lst[:LIST_CAP],
                               "sessions": [{k: text_field(x, k, n) for k, n in SESSION_CAPS.items()} for x in ss]}
            ids = list(dict.fromkeys(x["id"] for x in published[name]["sessions"] if x["id"]))
            return 200, "OK", {"numbers": number_sessions(pc_of(rule), ids)}
        to, frm, text = b.get("to"), b.get("from") or {}, b.get("text")
        if not isinstance(to, dict) or not isinstance(frm, dict) or not isinstance(text, str) or not text \
                or not isinstance(to.get("pc"), str) or not to["pc"]:
            raise ValueError("fields")
        if len(text.encode()) > AGENT_TEXT:
            raise TooLarge("text")
        dest = {"pc": to["pc"], "session": text_field(to, "session", SESSION_CAPS["id"])}
        src = {"pc": pc_of(rule), "session": text_field(frm, "session", SESSION_CAPS["id"]),
               "title": text_field(frm, "title", SESSION_CAPS["title"])}
    except TooLarge:
        return 413, "Payload Too Large", None
    except ValueError:
        return 400, "Bad Request", None
    target = next((r for r in rules() if has_agents(r) and pc_of(r) == dest["pc"]), None)
    if not target:
        return 404, "Not Found", None
    now, recent = time.time(), sends.setdefault(name, collections.deque())
    while recent and recent[0] <= now - RATE_WINDOW:
        recent.popleft()
    if len(recent) >= RATE:
        return 429, "Too Many Requests", None
    recent.append(now)
    eid = new_id()
    enqueue(target, None, None, {"agent": {"from": src, "to": dest, "text": text, "id": eid}}, eid)
    return 200, "OK", {"id": eid, "online": bool(clients.get(target["name"]))}


async def reply(w, code, text):
    w.write(f"HTTP/1.1 {code} {text}\r\nContent-Type: text/plain\r\nContent-Length: {len(text) + 1}\r\n"
            f"Connection: close\r\n\r\n{text}\n".encode())
    await w.drain()


async def respond(w, code, text, obj):
    if obj is None and code != 204:
        return await reply(w, code, text)
    data = b"" if obj is None else json.dumps(obj).encode()
    w.write(f"HTTP/1.1 {code} {text}\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\n"
            f"Connection: close\r\n\r\n".encode() + data)
    await w.drain()


async def pipe(r, w):
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        try:
            w.close()
        except Exception:
            pass


async def handle(cr, cw):
    who = "-"
    try:
        head = await asyncio.wait_for(cr.readuntil(b"\r\n\r\n"), 30)
        if len(head) > 32768:
            return await reply(cw, 431, "Request Header Fields Too Large")
        lines = head.decode("latin-1").split("\r\n")
        method, target, version = lines[0].split(" ")
        hdrs = [l.split(":", 1) for l in lines[1:] if ":" in l]
        h = {k.strip().lower(): v.strip() for k, v in hdrs}
        raw = target.split("?", 1)[0]
        path = urllib.parse.unquote(raw)
        if sum(k.strip().lower() == "content-length" for k, _ in hdrs) > 1 \
                or "transfer-encoding" in h or "/." in path or "//" in path or not path.startswith("/"):
            return await reply(cw, 400, "Bad Request")
        n = int(h.get("content-length") or 0)
        if n > (AGENT_BODY if path.startswith("/v1/agents/") else MAX_BODY):
            return await reply(cw, 413, "Payload Too Large")
        if h.get("expect", "").lower() == "100-continue":
            cw.write(b"HTTP/1.1 100 Continue\r\n\r\n")
        body = await asyncio.wait_for(cr.readexactly(n), 120) if n else b""
        auth = h.get("authorization", "")
        if method == "GET" and path == "/metrics":
            data = metrics().encode()
            cw.write(f"HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {len(data)}\r\n"
                     f"Connection: close\r\n\r\n".encode() + data)
            return await cw.drain()
        rule = rule_for(auth[7:].strip() if auth.lower().startswith("bearer ") else "")
        who = (rule or {}).get("name", "-")
        if not (method == "GET" and path == "/v1/health"):
            if not rule:
                print(f"401 {method} {raw}", flush=True)
                return await reply(cw, 401, "Unauthorized")
            if path.startswith("/v1/agents/"):  # answered here, never forwarded
                code, text, obj = agents(method, path, body, rule)
                print(f"{'ok' if code < 300 else code} {who} {method} {raw}", flush=True)
                return await respond(cw, code, text, obj)
            if path == "/v1/alertmanager":  # answered here
                if method != "POST" or "alertmanager" not in (rule.get("allow") or ()) \
                        or not rule.get("number") or not rule.get("recipients"):
                    print(f"403 {who} {method} {raw}", flush=True)
                    return await reply(cw, 403, "Forbidden")
                try:
                    d = json.loads(body)
                except ValueError:
                    d = None
                code = await alertmanager(rule, d) if isinstance(d, dict) else 400
                print(f"{'ok' if code < 300 else code} {who} {method} {raw}", flush=True)
                return await reply(cw, code, {200: "OK", 400: "Bad Request", 502: "Bad Gateway"}[code])
            if not allowed(method, path, body, rule):
                print(f"403 {who} {method} {raw}", flush=True)
                return await reply(cw, 403, "Forbidden")
        upgrade = h.get("upgrade", "").lower() == "websocket" and method == "GET"
        if QUEUE_DIR and method == "GET" and path.startswith("/v1/receive/"):
            q = urllib.parse.parse_qs(target.partition("?")[2])
            after = q.get("after", [""])[0]
            if not upgrade or "sec-websocket-key" not in h or not (after.isdigit() or after == ""):
                return await reply(cw, 400, "Bad Request")
            print(f"ok {who} {method} {raw}", flush=True)
            return await serve_client(cr, cw, who, h["sec-websocket-key"], int(after) if after else None)
        ur, uw = await asyncio.open_connection(*UPSTREAM)
        out = [f"{method} {target} {version}"] + [f"{k}:{v}" for k, v in hdrs if k.strip().lower() not in DROP]
        out += ["Connection: Upgrade"] if upgrade else ["Connection: close"]
        uw.write(("\r\n".join(out) + "\r\n\r\n").encode("latin-1") + body)
        await uw.drain()
        if method != "GET" or path != "/v1/health":
            print(f"ok {who} {method} {raw}", flush=True)
        if upgrade:  # websocket: both ways until either side closes
            await asyncio.gather(pipe(cr, uw), pipe(ur, cw))
        else:  # one request per connection: the client's further bytes are never forwarded
            await pipe(ur, cw)
    except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError, ValueError, ConnectionError, OSError) as e:
        if not isinstance(e, asyncio.IncompleteReadError) or e.partial:
            print(f"error {who}: {e!r}", flush=True)
    finally:
        try:
            cw.close()
        except Exception:
            pass


async def main():
    if QUEUE_DIR:
        global last_id
        os.makedirs(QUEUE_DIR, exist_ok=True)
        last_id = max([e["id"] for f in os.listdir(QUEUE_DIR) if f.endswith(".jsonl")
                       for e in load(urllib.parse.unquote(f[:-6]))] or [0])
        spawn(watch())
    if ACCOUNT_CHECK:
        spawn(check_accounts())
    srv = await asyncio.start_server(handle, "0.0.0.0", PORT, limit=65536)
    print(f"listening on {PORT}, upstream {UPSTREAM[0]}:{UPSTREAM[1]}", flush=True)
    async with srv:
        await srv.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
