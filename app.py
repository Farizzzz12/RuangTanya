import os
import re
import json
import time
import secrets
import logging
import sqlite3
from collections import defaultdict, deque
from functools import wraps
from flask import (
    Flask, render_template, request, redirect, url_for, session,
    jsonify, flash, Response, abort
)
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from google import genai

load_dotenv()
log = logging.getLogger("ruangtanya")
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "chatbot.db")

app = Flask(__name__)
# Agar URL og:image memakai https dan domain asli saat di belakang proxy/hosting
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
_key = os.getenv("SECRET_KEY")
if not _key or _key.startswith("isi_"):
    _key = secrets.token_hex(32)
    print("PERINGATAN: SECRET_KEY belum diisi di .env. Memakai kunci acak sementara (sesi login hilang tiap restart).")
app.secret_key = _key
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=64 * 1024)

MODEL = os.getenv("GEMINI_MODEL", "gemini-3.5-flash-lite")
client = genai.Client(api_key=os.getenv("GEMINI_API_KEY"))
SYSTEM = ("Kamu adalah RuangTanya, asisten AI yang ramah dan jujur. Jawab dalam bahasa Indonesia "
          "kecuali pengguna memakai bahasa lain. Jawaban ringkas, jelas, dan akurat; gunakan Markdown "
          "seperlunya; akui dengan terus terang jika tidak yakin.")
AI_ERROR = "Layanan AI sedang bermasalah. Coba lagi sebentar."

_hits = defaultdict(deque)


def limited(key, limit, window, add=True):
    now = time.time()
    q = _hits[key]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        return True
    if add:
        q.append(now)
    return False


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user',
        active INTEGER NOT NULL DEFAULT 1, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")
    cur.execute("""CREATE TABLE IF NOT EXISTS conversations (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, title TEXT NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")
    cur.execute("""CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL,
        project_title TEXT NOT NULL DEFAULT 'New Project', conversation_id INTEGER,
        sender TEXT NOT NULL, content TEXT NOT NULL, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)""")
    # Migrasi database lama
    if "active" not in [r["name"] for r in cur.execute("PRAGMA table_info(users)")]:
        cur.execute("ALTER TABLE users ADD COLUMN active INTEGER NOT NULL DEFAULT 1")
    if "conversation_id" not in [r["name"] for r in cur.execute("PRAGMA table_info(messages)")]:
        cur.execute("ALTER TABLE messages ADD COLUMN conversation_id INTEGER")
        rows = cur.execute("SELECT user_id, project_title, MAX(created_at) lu FROM messages GROUP BY user_id, project_title").fetchall()
        for r in rows:
            cid = cur.execute("INSERT INTO conversations (user_id, title, updated_at) VALUES (?,?,?)",
                              (r["user_id"], r["project_title"], r["lu"])).lastrowid
            cur.execute("UPDATE messages SET conversation_id=? WHERE user_id=? AND project_title=?",
                        (cid, r["user_id"], r["project_title"]))

    admin_user, admin_pass = os.getenv("ADMIN_USERNAME"), os.getenv("ADMIN_PASSWORD")
    if admin_user and admin_pass:
        row = cur.execute("SELECT id FROM users WHERE username = ?", (admin_user,)).fetchone()
        if row:
            cur.execute("UPDATE users SET role='admin', active=1 WHERE id=?", (row["id"],))
        else:
            cur.execute("INSERT INTO users (username, password_hash, role) VALUES (?,?, 'admin')",
                        (admin_user, generate_password_hash(admin_pass)))
    else:
        print("PERINGATAN: ADMIN_USERNAME / ADMIN_PASSWORD belum diisi di .env, akun admin belum dibuat.")
    conn.commit()
    conn.close()


@app.before_request
def guard():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    if request.method not in ("GET", "HEAD", "OPTIONS"):
        tok = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token") or ""
        if not secrets.compare_digest(tok, session["csrf"]):
            abort(400)
    if "user_id" in session:
        conn = get_db()
        u = conn.execute("SELECT active FROM users WHERE id=?", (session["user_id"],)).fetchone()
        conn.close()
        if not u or not u["active"]:
            session.clear()


@app.errorhandler(400)
def bad_request(e):
    if request.headers.get("X-CSRF-Token") is not None:
        return jsonify(error="Sesi kedaluwarsa. Muat ulang halaman."), 400
    return "Sesi kedaluwarsa. Kembali dan muat ulang halaman.", 400


@app.context_processor
def inject():
    return {"csrf_token": lambda: session.get("csrf", "")}


def login_required(f):
    @wraps(f)
    def wrapper(*a, **k):
        if "user_id" not in session:
            return redirect(url_for("login"))
        if session.get("role") == "admin":
            return redirect(url_for("admin"))
        return f(*a, **k)
    return wrapper


def admin_required(f):
    @wraps(f)
    def wrapper(*a, **k):
        if "user_id" not in session:
            return redirect(url_for("admin_login"))
        if session.get("role") != "admin":
            return redirect(url_for("index"))
        return f(*a, **k)
    return wrapper


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        if not re.fullmatch(r"[\w.-]{3,30}", username):
            flash("Username 3-30 karakter (huruf, angka, titik, garis).", "error")
            return redirect(url_for("register"))
        if len(password) < 8:
            flash("Password minimal 8 karakter.", "error")
            return redirect(url_for("register"))
        conn = get_db()
        if conn.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone():
            conn.close()
            flash("Username sudah terdaftar.", "error")
            return redirect(url_for("register"))
        conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?,?, 'user')",
                     (username, generate_password_hash(password)))
        conn.commit()
        conn.close()
        flash("Registrasi berhasil! Silakan masuk.", "success")
        return redirect(url_for("login"))
    return render_template("register.html")


def do_login(role, template, home, endpoint, wrong_msg):
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        key = f"login:{request.remote_addr}:{username.lower()}"
        if limited(key, 5, 300, add=False):
            flash("Terlalu banyak percobaan. Coba lagi dalam beberapa menit.", "error")
            return redirect(url_for(endpoint))
        conn = get_db()
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        conn.close()
        if user and check_password_hash(user["password_hash"], password):
            if not user["active"]:
                flash("Akun ini dinonaktifkan.", "error")
                return redirect(url_for(endpoint))
            if user["role"] != role:
                flash(wrong_msg, "error")
                return redirect(url_for(endpoint))
            session.clear()
            session.update(user_id=user["id"], username=user["username"], role=user["role"])
            return redirect(url_for(home))
        limited(key, 5, 300)
        flash("Username atau password salah.", "error")
        return redirect(url_for(endpoint))
    return render_template(template)


@app.route("/login", methods=["GET", "POST"])
def login():
    return do_login("user", "login.html", "index", "login", "Akun admin masuk lewat halaman admin.")


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    return do_login("admin", "admin_login.html", "admin", "admin_login", "Halaman ini khusus admin.")


@app.route("/logout", methods=["POST"])
def logout():
    was_admin = session.get("role") == "admin"
    session.clear()
    return redirect(url_for("admin_login" if was_admin else "login"))


def own_conv(conn, cid):
    row = conn.execute("SELECT * FROM conversations WHERE id=? AND user_id=?", (cid, session["user_id"])).fetchone()
    if not row:
        conn.close()
        abort(404)
    return row


def msgs_of(conn, cid):
    return [dict(r) for r in conn.execute(
        "SELECT sender, content FROM messages WHERE conversation_id=? ORDER BY id", (cid,))]


@app.route("/")
@login_required
def index():
    conn = get_db()
    convs = [dict(r) for r in conn.execute(
        "SELECT id, title, updated_at FROM conversations WHERE user_id=? ORDER BY updated_at DESC, id DESC",
        (session["user_id"],))]
    active = session.get("active_conv")
    if active not in {c["id"] for c in convs}:
        active = None
    initial = msgs_of(conn, active) if active else []
    conn.close()
    return render_template("index.html", username=session.get("username"),
                           conversations=convs, active_id=active, initial=initial)


@app.route("/api/conversations/new", methods=["POST"])
@login_required
def api_new():
    session.pop("active_conv", None)
    return jsonify(ok=True)


@app.route("/api/conversations/<int:cid>", methods=["GET", "PATCH", "DELETE"])
@login_required
def api_conv(cid):
    conn = get_db()
    own_conv(conn, cid)
    if request.method == "GET":
        session["active_conv"] = cid
        out = msgs_of(conn, cid)
        conn.close()
        return jsonify(messages=out)
    if request.method == "PATCH":
        title = ((request.get_json(silent=True) or {}).get("title") or "").strip()[:60]
        if not title:
            conn.close()
            return jsonify(error="Judul tidak boleh kosong."), 400
        conn.execute("UPDATE conversations SET title=? WHERE id=?", (title, cid))
    else:
        conn.execute("DELETE FROM messages WHERE conversation_id=?", (cid,))
        conn.execute("DELETE FROM conversations WHERE id=?", (cid,))
        if session.get("active_conv") == cid:
            session.pop("active_conv", None)
    conn.commit()
    conn.close()
    return jsonify(ok=True)


@app.route("/api/conversations/<int:cid>/export")
@login_required
def api_export(cid):
    conn = get_db()
    conv = own_conv(conn, cid)
    out = [f"# {conv['title']}\n"]
    for m in msgs_of(conn, cid):
        out.append(f"**{'Anda' if m['sender'] == 'user' else 'RuangTanya'}:**\n\n{m['content']}\n")
    conn.close()
    return Response("\n".join(out), mimetype="text/markdown",
                    headers={"Content-Disposition": f"attachment; filename=percakapan-{cid}.md"})


@app.route("/account/password", methods=["POST"])
@login_required
def change_password():
    d = request.get_json(silent=True) or {}
    old, new = d.get("old", ""), d.get("new", "")
    conn = get_db()
    u = conn.execute("SELECT password_hash FROM users WHERE id=?", (session["user_id"],)).fetchone()
    if not check_password_hash(u["password_hash"], old):
        conn.close()
        return jsonify(error="Password lama salah."), 400
    if len(new) < 8:
        conn.close()
        return jsonify(error="Password baru minimal 8 karakter."), 400
    conn.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(new), session["user_id"]))
    conn.commit()
    conn.close()
    return jsonify(ok=True)


def ev(**k):
    return json.dumps(k, ensure_ascii=False) + "\n"


@app.route("/chat/stream", methods=["POST"])
@login_required
def chat_stream():
    d = request.get_json(silent=True) or {}
    uid = session["user_id"]
    if limited(f"chat:{uid}", 20, 60):
        return jsonify(error="Terlalu banyak permintaan. Tunggu sebentar."), 429
    text = (d.get("message") or "").strip()[:2000]
    regen = bool(d.get("regenerate"))
    cid = d.get("conversation_id")
    conn = get_db()
    is_new = not cid
    if cid:
        title = own_conv(conn, int(cid))["title"]
        cid = int(cid)
    else:
        if not text or regen:
            conn.close()
            return jsonify(error="Pesan tidak boleh kosong."), 400
        title = text[:40] + ("…" if len(text) > 40 else "")
        cid = conn.execute("INSERT INTO conversations (user_id, title) VALUES (?,?)", (uid, title)).lastrowid
        conn.commit()
    if regen:
        conn.execute("""DELETE FROM messages WHERE conversation_id=? AND sender='bot' AND id >
            (SELECT COALESCE(MAX(id),0) FROM messages WHERE conversation_id=? AND sender='user')""", (cid, cid))
        conn.commit()
    elif not text:
        conn.close()
        return jsonify(error="Pesan tidak boleh kosong."), 400
    hist = conn.execute("""SELECT sender, content FROM (SELECT id, sender, content FROM messages
        WHERE conversation_id=? ORDER BY id DESC LIMIT 20) ORDER BY id""", (cid,)).fetchall()
    conn.close()
    contents = [{"role": "user" if m["sender"] == "user" else "model", "parts": [{"text": m["content"]}]} for m in hist]
    if not regen:
        contents.append({"role": "user", "parts": [{"text": text}]})
    if not contents:
        return jsonify(error="Belum ada pesan untuk diulang."), 400

    def gen():
        out, announced = [], False
        try:
            for ch in client.models.generate_content_stream(model=MODEL, contents=contents, config={"system_instruction": SYSTEM}):
                if ch.text:
                    if not announced:
                        announced = True
                        yield ev(cid=cid, title=title)
                    out.append(ch.text)
                    yield ev(t=ch.text)
        except Exception:
            log.exception("Gemini error")
            yield ev(error=AI_ERROR)
        finally:
            reply = "".join(out)
            c = get_db()
            if reply.strip():
                if not regen:
                    c.execute("INSERT INTO messages (user_id, conversation_id, sender, content) VALUES (?,?, 'user', ?)", (uid, cid, text))
                c.execute("INSERT INTO messages (user_id, conversation_id, sender, content) VALUES (?,?, 'bot', ?)", (uid, cid, reply))
                c.execute("UPDATE conversations SET updated_at=CURRENT_TIMESTAMP WHERE id=?", (cid,))
            elif is_new:
                c.execute("DELETE FROM conversations WHERE id=?", (cid,))
            c.commit()
            c.close()

    return Response(gen(), mimetype="application/x-ndjson",
                    headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


@app.route("/admin")
@admin_required
def admin():
    q = request.args.get("q", "").strip()
    conn = get_db()
    users = conn.execute("SELECT id, username, role, active, created_at FROM users ORDER BY id DESC").fetchall()
    chats = conn.execute("""SELECT u.username, c.title AS project_title, m.sender, m.content, m.created_at
        FROM messages m JOIN users u ON m.user_id = u.id LEFT JOIN conversations c ON c.id = m.conversation_id
        WHERE (? = '' OR m.content LIKE ? OR u.username LIKE ?) ORDER BY m.id DESC LIMIT 100""",
        (q, f"%{q}%", f"%{q}%")).fetchall()
    total = conn.execute("SELECT COUNT(*) AS t FROM messages").fetchone()["t"]
    conn.close()
    return render_template("admin.html", username=session.get("username"), users=users, chats=chats, q=q,
                           total_users=len([u for u in users if u["role"] == "user"]), total_messages=total)


@app.route("/admin/users/<int:uid>/<action>", methods=["POST"])
@admin_required
def admin_user(uid, action):
    conn = get_db()
    u = conn.execute("SELECT * FROM users WHERE id=? AND role='user'", (uid,)).fetchone()
    if not u or action not in ("toggle", "delete", "reset"):
        conn.close()
        abort(404)
    if action == "toggle":
        conn.execute("UPDATE users SET active = 1 - active WHERE id=?", (uid,))
        flash(f"Status {u['username']} diubah.", "success")
    elif action == "reset":
        pw = secrets.token_urlsafe(8)
        conn.execute("UPDATE users SET password_hash=? WHERE id=?", (generate_password_hash(pw), uid))
        flash(f"Password baru untuk {u['username']}: {pw} (catat sekarang, tidak ditampilkan lagi).", "success")
    else:
        conn.execute("DELETE FROM messages WHERE user_id=?", (uid,))
        conn.execute("DELETE FROM conversations WHERE user_id=?", (uid,))
        conn.execute("DELETE FROM users WHERE id=?", (uid,))
        flash(f"Pengguna {u['username']} dihapus.", "success")
    conn.commit()
    conn.close()
    return redirect(url_for("admin"))


init_db()

if __name__ == "__main__":
    app.run(debug=os.getenv("FLASK_DEBUG") == "1")
