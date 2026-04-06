"""
The Gotham Sentinel — Puzzle Protocol Edition (Local Only, Single File)


What you get:
- Auth: Register/Login (bcrypt, salted)
- Tools: Secure Password, Domain→IP, SHA-256 Hash, Port Scan (1–1024), /24 Network Scan
- Logs: SQLite (WAL + timeout), timezone-aware UTC timestamps
- UI: Inline template; CSS wrapped in {% raw %} … {% endraw %} to avoid Jinja parsing
- Nightfall Game (4 levels) with lockouts AND themed, dark-evil interstitial page after each level:
   L1: SHA-256 proof -> “Joker’s Static” interstitial
   L2: Base64 decode -> “Riddler’s Glyphs” interstitial
   L3: Log forensics -> “Scarecrow’s Toxin” interstitial
   L4: Port-knocking riddle -> “Bane’s Breakpoint” finale


Ethics: Scan only hosts/networks you own or are permitted to test.
"""


from flask import Flask, request, redirect, url_for, session, render_template_string
import sqlite3
import bcrypt
import socket
import hashlib
import secrets
import threading
from typing import List, Optional
from datetime import datetime, timezone, timedelta


# -----------------------------------------------------------------------------
# App setup (local only)
# -----------------------------------------------------------------------------
app = Flask(__name__)
app.secret_key = secrets.token_hex(16)  # dev secret; set persistent secret in prod
DB_FILE = "batcomputer.db"


# -----------------------------------------------------------------------------
# DB helpers (WAL + timeout + dict rows)
# -----------------------------------------------------------------------------
def get_conn():
   conn = sqlite3.connect(DB_FILE, timeout=10, check_same_thread=False)
   conn.execute("PRAGMA journal_mode=WAL;")
   conn.row_factory = sqlite3.Row
   return conn


def init_db():
   with get_conn() as conn:
       cur = conn.cursor()
       cur.execute("""
           CREATE TABLE IF NOT EXISTS users (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               username TEXT UNIQUE NOT NULL,
               password_hash BLOB NOT NULL
           )
       """)
       cur.execute("""
           CREATE TABLE IF NOT EXISTS logs (
               id INTEGER PRIMARY KEY AUTOINCREMENT,
               username TEXT NOT NULL,
               tool TEXT NOT NULL,
               details TEXT,
               timestamp TEXT NOT NULL
           )
       """)
       # Nightfall game progress
       cur.execute("""
           CREATE TABLE IF NOT EXISTS game_progress (
               username TEXT PRIMARY KEY,
               level INTEGER NOT NULL DEFAULT 1,
               tries INTEGER NOT NULL DEFAULT 0,
               locked_until TEXT
           )
       """)
       conn.commit()


def log_action(username: str, tool: str, details: str):
   """Append a non-sensitive audit record (UTC, ISO-8601)."""
   with get_conn() as conn:
       cur = conn.cursor()
       ts = datetime.now(timezone.utc).isoformat()
       cur.execute(
           "INSERT INTO logs (username, tool, details, timestamp) VALUES (?,?,?,?)",
           (username, tool, details, ts),
       )
       conn.commit()


# -----------------------------------------------------------------------------
# Nightfall helpers (progress + lockouts)
# -----------------------------------------------------------------------------
def game_get_progress(username: str):
   with get_conn() as conn:
       cur = conn.cursor()
       row = cur.execute(
           "SELECT level, tries, locked_until FROM game_progress WHERE username=?",
           (username,),
       ).fetchone()
       if not row:
           cur.execute(
               "INSERT INTO game_progress (username, level, tries, locked_until) VALUES (?,?,?,?)",
               (username, 1, 0, None),
           )
           conn.commit()
           return {"level": 1, "tries": 0, "locked_until": None}
       return {"level": row["level"], "tries": row["tries"], "locked_until": row["locked_until"]}


def game_set_progress(username: str, level: Optional[int] = None, tries: Optional[int] = None, locked_until: Optional[str] = None):
   current = game_get_progress(username)
   new_level = current["level"] if level is None else level
   new_tries = current["tries"] if tries is None else tries
   new_locked = current["locked_until"] if locked_until is None else locked_until
   with get_conn() as conn:
       cur = conn.cursor()
       cur.execute(
           "UPDATE game_progress SET level=?, tries=?, locked_until=? WHERE username=?",
           (new_level, new_tries, new_locked, username),
       )
       conn.commit()


def lock_or_increment(username: str, tries: int, limit: int = 5, seconds: int = 60):
   """Increment tries; if over limit, set a temporary lock and reset tries."""
   new_tries = tries + 1
   if new_tries >= limit:
       until = (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat()
       game_set_progress(username, tries=0, locked_until=until)
       return ("lock", until)
   game_set_progress(username, tries=new_tries)
   return ("tries", new_tries)


# -----------------------------------------------------------------------------
# HTML shell (CSS wrapped in {% raw %})
# -----------------------------------------------------------------------------
BASE = """
<!doctype html>
<html>
<head>
<meta charset="utf-8">
<title>🛡️ The Gotham Sentinel</title>
<style>
{% raw %}
 body { font-family: system-ui, Arial; margin: 24px; background:#0b0f14; color:#e6eef6; }
 a { color:#6ee7b7; text-decoration:none; }
 .wrap { max-width: 900px; margin: 0 auto; }
 .card { background:#0f1720; border-radius:12px; padding:16px; margin:12px 0; box-shadow:0 2px 10px rgba(0,0,0,.5); }
 input, button { padding:8px 10px; border:none; border-radius:6px; }
 input[type=text], input[type=password], input[type=number] { width: 320px; max-width: 90%; }
 button { background:#6ee7b7; color:#081018; cursor:pointer; }
 .danger { color:#ff6b6b; }
 .success { color:#7ee787; }
 .muted { color:#9aa7b2; }
 ul.logs { list-style: none; padding-left: 0; }
 ul.logs li { border-bottom:1px solid #14202a; padding:6px 0; }
 code { background:#111827; padding:2px 6px; border-radius:6px; }
 .small { font-size: 0.9em; }
{% endraw %}
</style>
</head>
<body>
<div class="wrap">
 <div class="card" style="display:flex; align-items:center; justify-content:space-between;">
   <div>
     <h1 style="margin:0;">🛡️ The Gotham Sentinel</h1>
     <div class="muted small">Ethical use only. Scan only with permission.</div>
   </div>
   <div>
     {% if username %}
       <span>Logged in as <strong>{{username}}</strong> • </span>
       <a href="{{ url_for('dashboard') }}">Dashboard</a> •
       <a href="{{ url_for('view_logs') }}">Logs</a> •
       <a href="{{ url_for('nightfall') }}">Nightfall</a> •
       <a href="{{ url_for('logout') }}">Logout</a>
     {% else %}
       <a href="{{ url_for('login') }}">Login</a> •
       <a href="{{ url_for('register') }}">Register</a>
     {% endif %}
   </div>
 </div>


 <div class="card">
   {{ body|safe }}
 </div>


 <div class="muted" style="text-align:center; margin-top:10px;">
   © The Gotham Sentinel — authorized defensive testing & training only.
 </div>
</div>
</body>
</html>
"""


def page(username, body_html):
   return render_template_string(BASE, username=username, body=body_html)


# -----------------------------------------------------------------------------
# Auth
# -----------------------------------------------------------------------------
REGISTER_FORM = """
<h2>Create account</h2>
<form method="post">
 <p><label>Username<br><input name="username" required></label></p>
 <p><label>Password<br><input name="password" type="password" required></label></p>
 <p><button type="submit">Register</button></p>
 <p><a href="/login">Already have an account? Login</a></p>
</form>
"""


LOGIN_FORM = """
<h2>Login</h2>
<form method="post">
 <p><label>Username<br><input name="username" required></label></p>
 <p><label>Password<br><input name="password" type="password" required></label></p>
 <p><button type="submit">Login</button></p>
 <p><a href="/register">Create account</a></p>
</form>
"""


@app.route("/register", methods=["GET","POST"])
def register():
   if request.method == "POST":
       username = request.form.get("username","").strip()
       password = request.form.get("password","")
       if not username or not password:
           return page(None, "<p class='danger'>Username and password are required.</p>"+REGISTER_FORM)
       hashed = bcrypt.hashpw(password.encode(), bcrypt.gensalt())
       try:
           with get_conn() as conn:
               cur = conn.cursor()
               cur.execute("INSERT INTO users (username, password_hash) VALUES (?,?)", (username, hashed))
               conn.commit()
           log_action(username, "REGISTER", "User registered")
           return redirect(url_for("login"))
       except sqlite3.IntegrityError:
           return page(None, "<p class='danger'>Username already exists.</p>"+REGISTER_FORM)
   return page(None, REGISTER_FORM)


@app.route("/", methods=["GET","POST"])
@app.route("/login", methods=["GET","POST"])
def login():
   if request.method == "POST":
       username = request.form.get("username","").strip()
       password = request.form.get("password","")
       with get_conn() as conn:
           cur = conn.cursor()
           cur.execute("SELECT password_hash FROM users WHERE username=?", (username,))
           row = cur.fetchone()
       if row and bcrypt.checkpw(password.encode(), bytes(row["password_hash"])):
           session["username"] = username
           log_action(username, "LOGIN", "User logged in")
           return redirect(url_for("dashboard"))
       return page(None, "<p class='danger'>Invalid username or password.</p>"+LOGIN_FORM)
   return page(None, LOGIN_FORM)


@app.route("/logout")
def logout():
   user = session.get("username")
   if user:
       log_action(user, "LOGOUT", "User logged out")
   session.pop("username", None)
   return redirect(url_for("login"))


# -----------------------------------------------------------------------------
# Dashboard
# -----------------------------------------------------------------------------
@app.route("/dashboard")
def dashboard():
   if "username" not in session:
       return redirect(url_for("login"))
   body = f"""
   <h2>Welcome, {session['username']}</h2>
   <p>Select your tool:</p>
   <ul>
     <li><a href="{url_for('tool_password')}">Generate Secure Password</a></li>
     <li><a href="{url_for('tool_domain_ip')}">Domain → IP</a></li>
     <li><a href="{url_for('tool_hash_text')}">Hash Text (SHA-256)</a></li>
     <li><a href="{url_for('tool_scan_ports')}">Open Port Scanner (1–1024)</a></li>
     <li><a href="{url_for('tool_network_scan')}">/24 Network Scan</a></li>
     <li><a href="{url_for('nightfall')}">🎮 Nightfall (Secret Game)</a></li>
     <li><a href="{url_for('view_logs')}">View Audit Log</a></li>
   </ul>
   """
   return page(session["username"], body)


# -----------------------------------------------------------------------------
# Tools
# -----------------------------------------------------------------------------
@app.route("/tool/password", methods=["GET","POST"])
def tool_password():
   if "username" not in session:
       return redirect(url_for("login"))
   if request.method == "POST":
       length_str = request.form.get("length","16")
       try:
           length = max(8, min(64, int(length_str)))
       except ValueError:
           length = 16
       alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()-_=+[]{};:,.?/|"
       password = "".join(secrets.choice(alphabet) for _ in range(length))
       log_action(session["username"], "Generate Password", f"length={length}")
       body = f"<h2>Generated Password</h2><p class='success'><code>{password}</code></p><p class='muted'>Shown once. Not stored in logs.</p>"
       return page(session["username"], body)
   form = """
   <h2>Generate Secure Password</h2>
   <form method="post">
     <label>Length (8–64)<br><input type="number" name="length" value="16" min="8" max="64"></label>
     <p><button type="submit">Generate</button></p>
   </form>
   """
   return page(session["username"], form)


DOMAIN_FORM = """
<h2>Domain → IP</h2>
<form method="post">
 <label>Domain<br><input name="domain" placeholder="example.com" required></label>
 <p><button type="submit">Lookup</button></p>
</form>
"""


@app.route("/tool/domain", methods=["GET","POST"])
def tool_domain_ip():
   if "username" not in session:
       return redirect(url_for("login"))
   if request.method == "POST":
       domain = request.form.get("domain","").strip()
       if not domain:
           return page(session["username"], "<p class='danger'>Please enter a domain.</p>"+DOMAIN_FORM)
       try:
           ip_addr = socket.gethostbyname(domain)
           log_action(session["username"], "Domain→IP", f"{domain} → {ip_addr}")
           return page(session["username"], f"<h2>Domain Lookup</h2><p class='success'><code>{domain}</code> resolves to <code>{ip_addr}</code></p>")
       except socket.gaierror:
           log_action(session["username"], "Domain→IP", f"Failed to resolve {domain}")
           return page(session["username"], f"<h2>Domain Lookup</h2><p class='danger'>Could not resolve: <code>{domain}</code></p>")
   return page(session["username"], DOMAIN_FORM)


HASH_FORM = """
<h2>Hash Text (SHA-256)</h2>
<form method="post">
 <label>Text<br><input name="text" required></label>
 <p><button type="submit">Hash</button></p>
</form>
"""


@app.route("/tool/hash", methods=["GET","POST"])
def tool_hash_text():
   if "username" not in session:
       return redirect(url_for("login"))
   if request.method == "POST":
       text = request.form.get("text","")
       if text == "":
           return page(session["username"], "<p class='danger'>Text cannot be empty.</p>"+HASH_FORM)
       digest = hashlib.sha256(text.encode()).hexdigest()
       log_action(session["username"], "SHA-256", "hash produced")
       return page(session["username"], f"<h2>SHA-256 Hash</h2><p class='success'><code>{digest}</code></p>")
   return page(session["username"], HASH_FORM)


PORT_SCAN_FORM = """
<h2>Open Port Scanner (1–1024)</h2>
<form method="post">
 <label>Target IP or domain<br><input name="target" placeholder="192.168.1.10 or example.com" required></label>
 <p class="muted">Scans TCP ports 1–1024 using threaded connect checks. Use only with permission.</p>
 <p><button type="submit">Scan</button></p>
</form>
"""


@app.route("/tool/scan_ports", methods=["GET","POST"])
def tool_scan_ports():
   if "username" not in session:
       return redirect(url_for("login"))
   if request.method == "POST":
       host = request.form.get("target","").strip()
       if not host:
           return page(session["username"], "<p class='danger'>Please enter a target IP or domain.</p>"+PORT_SCAN_FORM)
       try:
           target_ip = socket.gethostbyname(host)
       except socket.gaierror:
           return page(session["username"], f"<p class='danger'>Invalid host: <code>{host}</code></p>"+PORT_SCAN_FORM)


       open_ports: List[int] = []
       lock = threading.Lock()


       def check_port(port: int):
           try:
               with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                   s.settimeout(0.4)
                   result = s.connect_ex((target_ip, port))
                   if result == 0:
                       with lock:
                           open_ports.append(port)
           except (OSError, socket.error):
               pass


       threads = []
       for port in range(1, 1025):
           t = threading.Thread(target=check_port, args=(port,), daemon=True)
           threads.append(t)
           t.start()
       for t in threads:
           t.join()


       open_ports.sort()
       log_action(session["username"], "Port Scan", f"{target_ip} open={open_ports}")
       pretty = ", ".join(str(p) for p in open_ports) if open_ports else "None found on 1–1024"
       body = f"<h2>Open Ports for <code>{host}</code> (<code>{target_ip}</code>)</h2><p class='success'>{pretty}</p>"
       return page(session["username"], body)


   return page(session["username"], PORT_SCAN_FORM)


NET_SCAN_FORM = """
<h2>/24 Network Scan</h2>
<form method="post">
 <label>Subnet (must end with a dot)<br><input name="subnet" placeholder="192.168.1." required></label>
 <p class="muted">Probes 192.168.1.1–254 on ports 80/443 (quick TCP). Use only with permission.</p>
 <p><button type="submit">Scan</button></p>
</form>
"""


@app.route("/tool/network_scan", methods=["GET","POST"])
def tool_network_scan():
   if "username" not in session:
       return redirect(url_for("login"))
   if request.method == "POST":
       subnet = request.form.get("subnet","").strip()
       if not subnet.endswith("."):
           return page(session["username"], "<p class='danger'>Enter a subnet ending with a dot, e.g., <code>192.168.1.</code></p>"+NET_SCAN_FORM)


       live: List[str] = []
       lock = threading.Lock()


       def probe(ip_addr: str):
           found = False
           for p in (80, 443):
               try:
                   with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                       s.settimeout(0.2)
                       if s.connect_ex((ip_addr, p)) == 0:
                           found = True
                           break
               except (OSError, socket.error):
                   continue
           if found:
               with lock:
                   live.append(ip_addr)


       threads = []
       for i in range(1, 255):
           ip_addr = f"{subnet}{i}"
           t = threading.Thread(target=probe, args=(ip_addr,), daemon=True)
           threads.append(t)
           t.start()
       for t in threads:
           t.join()


       live.sort(key=lambda x: tuple(int(n) for n in x.split(".")))
       log_action(session["username"], "Network Scan", f"{subnet}0/24 live={len(live)}")
       body = f"<h2>Live Hosts in <code>{subnet}0/24</code></h2><p class='success'>{live if live else 'None detected via quick TCP probe to 80/443'}</p><p class='muted'>Quick probe; not all hosts will respond.</p>"
       return page(session["username"], body)


   return page(session["username"], NET_SCAN_FORM)


# -----------------------------------------------------------------------------
# Nightfall: 4 Levels + Themed Interstitials
# -----------------------------------------------------------------------------
LEVEL2_B64 = "c2lsZW50Z3VhcmRpYW4="  # "silentguardian"
LOG_SNIPPET = [
   '192.168.1.42 - - [09/Aug/2025:12:01:02 +0000] "GET /index.html HTTP/1.1" 200 "-" "Mozilla/5.0"',
   '203.0.113.77 - - [09/Aug/2025:12:01:04 +0000] "GET /admin HTTP/1.1" 404 "-" "curl/8.0"',
   '192.168.1.42 - - [09/Aug/2025:12:01:05 +0000] "GET /style.css HTTP/1.1" 200 "-" "Mozilla/5.0"',
   '203.0.113.77 - - [09/Aug/2025:12:01:06 +0000] "POST /login HTTP/1.1" 401 "-" "curl/8.0"',
   '192.168.1.50 - - [09/Aug/2025:12:01:07 +0000] "GET /favicon.ico HTTP/1.1" 200 "-" "Mozilla/5.0"',
]
LEVEL3_ANSWER_IP = "203.0.113.77"
LEVEL4_SEQUENCE = "22,80,443"  # SSH, HTTP, HTTPS


def _locked_message(locked_until_iso: str):
   return f"<p class='danger'>Too many incorrect attempts. Try again later. Locked until: <code>{locked_until_iso}</code></p>"


@app.route("/nightfall", methods=["GET", "POST"])
def nightfall():
   if "username" not in session:
       return redirect(url_for("login"))
   username = session["username"]


   prog = game_get_progress(username)
   level = prog["level"]
   tries = prog["tries"]
   locked_until = prog["locked_until"]


   # enforce lock if active
   if locked_until:
       try:
           lock_dt = datetime.fromisoformat(locked_until)
           if lock_dt.tzinfo is None:
               lock_dt = lock_dt.replace(tzinfo=timezone.utc)
           if datetime.now(timezone.utc) < lock_dt:
               return page(username, "<h2>Nightfall</h2>" + _locked_message(locked_until))
       except ValueError:
           pass


   # POST handling per level
   if request.method == "POST":
       answer = request.form.get("answer", "").strip()


       if level == 1:
           expected = hashlib.sha256(f"{username.lower()}:gotham".encode()).hexdigest()
           if answer.lower() == expected:
               game_set_progress(username, level=2, tries=0, locked_until=None)
               log_action(username, "Nightfall", "Level 1 solved")
               return page(username, joker_interstitial(next_url=url_for('nightfall')))
           state, val = lock_or_increment(username, tries)
           if state == "lock":
               return page(username, "<h2>Nightfall</h2>" + _locked_message(val))
           return page(username, f"<h2>Nightfall</h2><p class='danger'>Incorrect. Attempts: {val}/5</p>" + level1_form(username))


       if level == 2:
           if answer.lower() == "silentguardian":
               game_set_progress(username, level=3, tries=0, locked_until=None)
               log_action(username, "Nightfall", "Level 2 solved")
               return page(username, riddler_interstitial(next_url=url_for('nightfall')))
           state, val = lock_or_increment(username, tries)
           if state == "lock":
               return page(username, "<h2>Nightfall</h2>" + _locked_message(val))
           return page(username, f"<h2>Nightfall</h2><p class='danger'>Incorrect. Attempts: {val}/5</p>" + level2_form(LEVEL2_B64))


       if level == 3:
           if answer == LEVEL3_ANSWER_IP:
               game_set_progress(username, level=4, tries=0, locked_until=None)
               log_action(username, "Nightfall", "Level 3 solved")
               return page(username, scarecrow_interstitial(next_url=url_for('nightfall')))
           state, val = lock_or_increment(username, tries)
           if state == "lock":
               return page(username, "<h2>Nightfall</h2>" + _locked_message(val))
           return page(username, f"<h2>Nightfall</h2><p class='danger'>Not that one. Attempts: {val}/5</p>" + level3_form(LOG_SNIPPET))


       if level == 4:
           normalized = answer.replace(" ", "")
           if normalized == LEVEL4_SEQUENCE:
               game_set_progress(username, level=5, tries=0, locked_until=None)
               log_action(username, "Nightfall", "Level 4 solved")
               return page(username, bane_interstitial(final=True))
           state, val = lock_or_increment(username, tries)
           if state == "lock":
               return page(username, "<h2>Nightfall</h2>" + _locked_message(val))
           return page(username, f"<h2>Nightfall</h2><p class='danger'>Sequence incorrect. Attempts: {val}/5</p>" + level4_form())


       # Beyond current levels
       return page(username, bane_interstitial(final=True))


   # GET — show prompt for current level
   if level == 1:
       return page(username, "<h2>Nightfall</h2>" + level1_form(username))
   if level == 2:
       return page(username, "<h2>Nightfall</h2>" + level2_form(LEVEL2_B64))
   if level == 3:
       return page(username, "<h2>Nightfall</h2>" + level3_form(LOG_SNIPPET))
   if level == 4:
       return page(username, "<h2>Nightfall</h2>" + level4_form())
   return page(username, bane_interstitial(final=True))


# ---- Nightfall level UIs ----
def level1_form(username: str) -> str:
   return f"""
   <div class="card">
     <h3>Level 1 — Proof of Allegiance</h3>
     <p>Compute the SHA-256 of <code>"{username.lower()}:gotham"</code> (exactly, no spaces, username lowercased).</p>
     <p>Submit the 64-character hex digest.</p>
     <form method="post">
       <input name="answer" placeholder="a3b1... (64 hex chars)" required>
       <button type="submit">Submit</button>
     </form>
     <p class="muted small">Hint: Use the Sentinel's <em>Hash Text (SHA-256)</em> tool.</p>
   </div>
   """


def level2_form(b64_text: str) -> str:
   return f"""
   <div class="card">
     <h3>Level 2 — Decode the Whisper</h3>
     <p>Base64 decode this string to reveal the passphrase:</p>
     <p><code>{b64_text}</code></p>
     <form method="post">
       <input name="answer" placeholder="decoded passphrase" required>
       <button type="submit">Submit</button>
     </form>
     <p class="muted small">Hint: Search “base64 decode” or write a tiny Python snippet.</p>
   </div>
   """


def level3_form(snippet_lines: List[str]) -> str:
   items = "".join(f"<li><code>{line}</code></li>" for line in snippet_lines)
   return f"""
   <div class="card">
     <h3>Level 3 — Log Forensics</h3>
     <p>From the server access log snippet below, identify the <em>suspicious</em> IP address making admin/login probes.</p>
     <ul>{items}</ul>
     <form method="post">
       <input name="answer" placeholder="e.g., 203.0.113.77" required>
       <button type="submit">Submit</button>
     </form>
     <p class="muted small">Hint: Look for odd endpoints, status codes, or user agents.</p>
   </div>
   """


def level4_form() -> str:
   return """
   <div class="card">
     <h3>Level 4 — Port Knocking Riddle</h3>
     <p>"Three knocks open the gate. First, the silent guardian; next, the welcoming hall; last, the encrypted keep."</p>
     <p>Enter the <em>TCP port sequence</em> as CSV (e.g., <code>1,2,3</code>).</p>
     <form method="post">
       <input name="answer" placeholder="?, ?, ?" required>
       <button type="submit">Submit</button>
     </form>
     <p class="muted small">
       Hints: "silent guardian" ≈ SSH, "welcoming hall" ≈ HTTP, "encrypted keep" ≈ HTTPS.
     </p>
   </div>
   """


# ---- Themed dark/evil interstitials ----
def joker_interstitial(next_url: str) -> str:
   return f"""
   <style>
     body {{ background:#120017; }}
     .card {{ background:linear-gradient(135deg,#1a001f,#3a003d); border:1px solid #6a1a6a; }}
     .glitch {{ font-size:2rem; letter-spacing:1px; text-shadow:2px 0 #0ff,-2px 0 #f0f, 0 2px #0ff, 0 -2px #f0f; }}
   </style>
   <div class="card">
     <h2 class="glitch">Joker’s Static</h2>
     <p>The laughter crackles through broken channels. Your answer slices the noise.</p>
     <p><a href="{next_url}">Proceed into the dark</a></p>
   </div>
   """


def riddler_interstitial(next_url: str) -> str:
   return f"""
   <style>
     body {{ background:#001a00; }}
     .card {{ background:linear-gradient(135deg,#002b00,#003d00); border:1px solid #00aa00; }}
     .matrix {{ font-family: monospace; color:#00ff88; }}
   </style>
   <div class="card matrix">
     <h2>Riddler’s Glyphs</h2>
     <p>Symbols fall like rain. You read the pattern others miss.</p>
     <p><a href="{next_url}">Unlock the next lock</a></p>
   </div>
   """


def scarecrow_interstitial(next_url: str) -> str:
   return f"""
   <style>
     body {{ background:#120e00; filter: none; }}
     .card {{ background:linear-gradient(135deg,#1e1700,#2c2200); border:1px solid #b58500; }}
     .haze {{ filter: blur(0.2px); opacity:0.95; }}
   </style>
   <div class="card haze">
     <h2>Scarecrow’s Toxin</h2>
     <p>Fear fogs the mind, yet you step through without trembling.</p>
     <p><a href="{next_url}">Face the final gate</a></p>
   </div>
   """


def bane_interstitial(final: bool = False) -> str:
   return f"""
   <style>
     body {{ background:#06090b; }}
     .card {{ background:linear-gradient(135deg,#0b1115,#111b21); border:1px solid #2f4858; }}
     .crack {{ letter-spacing:1px; text-transform:uppercase; }}
   </style>
   <div class="card">
     <h2 class="crack">{'Bane’s Breakpoint — Access Granted' if final else 'Bane’s Breakpoint'}</h2>
     <p>{'The lock yields. The vault opens. Welcome to the inner sanctum.' if final else 'Pressure builds. Test your strength.'}</p>
     <p><a href="/dashboard">Return to the Dashboard</a></p>
   </div>
   """


# -----------------------------------------------------------------------------
# Audit log
# -----------------------------------------------------------------------------
@app.route("/logs")
def view_logs():
   if "username" not in session:
       return redirect(url_for("login"))
   with get_conn() as conn:
       cur = conn.cursor()
       rows = cur.execute(
           "SELECT username, tool, details, timestamp FROM logs ORDER BY id DESC LIMIT 200"
       ).fetchall()
   items = "".join(
       f"<li><b>{r['username']}</b> • <i>{r['tool']}</i> • {r['details']} • "
       f"<span class='muted'>{r['timestamp']}</span></li>"
       for r in rows
   )
   return page(session["username"], f"<h2>Audit Log (most recent 200)</h2><ul class='logs'>{items or '<li>No activity yet.</li>'}</ul>")


# -----------------------------------------------------------------------------
# Run (local only)
# -----------------------------------------------------------------------------
if __name__ == "__main__":
   init_db()
   print("The Gotham Sentinel (local) is live at http://127.0.0.1:5003")
   app.run(host="127.0.0.1", port=5003, debug=False)

