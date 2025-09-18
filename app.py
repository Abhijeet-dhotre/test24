# app.py
import os
import sqlite3
import uuid
from flask import (
    Flask, render_template, request, redirect, url_for, session,
    jsonify, send_from_directory, abort, flash
)
from werkzeug.utils import secure_filename
import bcrypt

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_FOLDER = os.path.join(BASE_DIR, "static", "uploads")
DB_PATH = os.path.join(BASE_DIR, "database.db")

os.makedirs(UPLOAD_FOLDER, exist_ok=True)

app = Flask(__name__)
app.secret_key = "replace-this-with-a-secure-random-key"
app.config["UPLOAD_FOLDER"] = UPLOAD_FOLDER
app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024  # 10 MB max

# ---------- DB helpers ----------
def init_db():
    conn = sqlite3.connect(DB_PATH)
    c = conn.cursor()
    c.execute("""CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        name TEXT,
        email TEXT UNIQUE,
        password TEXT
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS posts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        filename TEXT,
        title TEXT,
        description TEXT,
        tags TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id)
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS likes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        post_id INTEGER,
        UNIQUE(user_id, post_id)
    )""")
    c.execute("""CREATE TABLE IF NOT EXISTS comments (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        post_id INTEGER,
        text TEXT,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id),
        FOREIGN KEY(post_id) REFERENCES posts(id)
    )""")
    conn.commit()
    conn.close()

def query_db(query, args=(), one=False, commit=False):
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(query, args)
    rv = None
    if commit:
        conn.commit()
    else:
        rv = cur.fetchall()
    conn.close()
    if not rv:
        return None if one else []
    return (rv[0] if one else rv)

init_db()

# ---------- Auth helpers ----------
def get_user_by_email(email):
    return query_db("SELECT id, username, name, email, password FROM users WHERE email = ?", (email,), one=True)

def get_user_by_username(username):
    return query_db("SELECT id, username, name, email FROM users WHERE username = ?", (username,), one=True)

def get_user_by_id(uid):
    return query_db("SELECT id, username, name, email FROM users WHERE id = ?", (uid,), one=True)

# ---------- Routes ----------
@app.route("/")
def index():
    featured_raw = query_db("""SELECT posts.id, posts.filename, posts.title, users.username FROM posts
                               JOIN users ON posts.user_id = users.id
                               ORDER BY posts.created_at DESC LIMIT 6""")
    featured = []
    for f in (featured_raw or []):
        pid, filename, title, uname = f
        if filename and os.path.exists(os.path.join(app.config["UPLOAD_FOLDER"], filename)):
            url = url_for("uploaded_file", filename=filename)
        else:
            url = "https://via.placeholder.com/800x600?text=Kolam+Preview"
        featured.append({"id": pid, "url": url, "title": title, "username": uname})
    return render_template("index.html", featured=featured, user=session.get("user_name"))

@app.route("/home")
def home():
    if "user_id" not in session:
        return redirect(url_for("signin"))
    raw = query_db("""SELECT posts.id, posts.filename, posts.title, posts.description, posts.tags, users.username, users.name,
                             (SELECT COUNT(*) FROM likes WHERE post_id = posts.id) as like_count,
                             (SELECT COUNT(*) FROM likes WHERE post_id = posts.id AND user_id = ?) as liked_by_me
                      FROM posts JOIN users ON posts.user_id = users.id
                      ORDER BY posts.created_at DESC""", (session["user_id"],))
    posts = []
    for p in (raw or []):
        pid = p[0]; filename = p[1]; title = p[2]; description = p[3]; tags = p[4]
        uname = p[5]; name = p[6]; like_count = p[7] if p[7] is not None else 0
        liked_by_me = bool(p[8]) if p[8] is not None else False
        if filename and os.path.exists(os.path.join(app.config["UPLOAD_FOLDER"], filename)):
            file_url = url_for("uploaded_file", filename=filename)
        else:
            file_url = "https://via.placeholder.com/800x600?text=No+Image"
        posts.append({
            "id": pid,
            "url": file_url,
            "filename": filename,
            "title": title,
            "description": description,
            "tags": tags,
            "username": uname,
            "name": name,
            "like_count": like_count,
            "liked_by_me": liked_by_me
        })
    return render_template("home.html", posts=posts, user=session.get("user_name"))

@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password")
        confirm = request.form.get("confirm")
        if not username or not name or not email or not password:
            return render_template("signup.html", error="All fields are required", hide_nav=True)
        if password != confirm:
            return render_template("signup.html", error="Passwords do not match", hide_nav=True)
        hashed = bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")
        try:
            query_db("INSERT INTO users (username, name, email, password) VALUES (?, ?, ?, ?)",
                     (username, name, email, hashed), commit=True)
            flash("Account created! Please sign in.")
            return redirect(url_for("signin"))
        except Exception:
            return render_template("signup.html", error="Username or email already exists", hide_nav=True)
    return render_template("signup.html", hide_nav=True)

@app.route("/signin", methods=["GET", "POST"])
def signin():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "").encode("utf-8")
        user = query_db("SELECT id, username, name, email, password FROM users WHERE email = ?", (email,), one=True)
        if user and bcrypt.checkpw(password, user[4].encode("utf-8")):
            session["user_id"] = user[0]
            session["user_name"] = user[2]
            session["username"] = user[1]
            return redirect(url_for("home"))
        return render_template("signin.html", error="Invalid credentials", hide_nav=True)
    return render_template("signin.html", hide_nav=True)

@app.route("/signout")
def signout():
    session.clear()
    return redirect(url_for("index"))

@app.route("/create", methods=["GET", "POST"])
def create():
    if "user_id" not in session:
        return redirect(url_for("signin"))
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        description = request.form.get("description", "").strip()
        tags = request.form.get("tags", "").strip()
        file = request.files.get("image")
        if not file or file.filename == "":
            return render_template("create.html", error="Please upload an image")
        filename = secure_filename(file.filename)
        unique = f"{uuid.uuid4().hex}_{filename}"
        path = os.path.join(app.config["UPLOAD_FOLDER"], unique)
        file.save(path)
        query_db("INSERT INTO posts (user_id, filename, title, description, tags) VALUES (?, ?, ?, ?, ?)",
                 (session["user_id"], unique, title, description, tags), commit=True)
        return redirect(url_for("home"))
    return render_template("create.html")

@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    full = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    if not os.path.exists(full):
        abort(404)
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)

# ---------- Likes ----------
@app.route("/like/<int:post_id>", methods=["POST"])
def like(post_id):
    if "user_id" not in session:
        return jsonify({"error": "not authenticated"}), 403
    uid = session["user_id"]
    existing = query_db("SELECT id FROM likes WHERE user_id = ? AND post_id = ?", (uid, post_id), one=True)
    if existing:
        existing_id = existing[0] if isinstance(existing, (list, tuple)) else existing
        query_db("DELETE FROM likes WHERE id = ?", (existing_id,), commit=True)
        liked = False
    else:
        query_db("INSERT INTO likes (user_id, post_id) VALUES (?, ?)", (uid, post_id), commit=True)
        liked = True
    count_row = query_db("SELECT COUNT(*) FROM likes WHERE post_id = ?", (post_id,), one=True)
    count = count_row[0] if count_row else 0
    return jsonify({"liked": liked, "count": count})

# ---------- Comments ----------
@app.route("/comments/<int:post_id>")
def get_comments(post_id):
    comments = query_db("""SELECT comments.text, users.username, users.name
                           FROM comments
                           JOIN users ON comments.user_id = users.id
                           WHERE comments.post_id = ?
                           ORDER BY comments.created_at ASC""", (post_id,))
    data = [{"text": c[0], "username": c[1], "name": c[2]} for c in (comments or [])]
    return jsonify(data)

@app.route("/comment/<int:post_id>", methods=["POST"])
def add_comment(post_id):
    if "user_id" not in session:
        return jsonify({"error": "not authenticated"}), 403
    text = request.json.get("text", "").strip()
    if not text:
        return jsonify({"error": "empty comment"}), 400
    query_db("INSERT INTO comments (user_id, post_id, text) VALUES (?, ?, ?)",
             (session["user_id"], post_id, text), commit=True)
    return jsonify({"success": True})

# ---------- Delete Post ----------
@app.route("/delete_post/<int:post_id>", methods=["POST"])
def delete_post(post_id):
    if "user_id" not in session:
        abort(403)
    # Ensure post belongs to current user
    row = query_db("SELECT filename, user_id FROM posts WHERE id = ?", (post_id,), one=True)
    if not row:
        abort(404)
    filename, uid = row
    if uid != session["user_id"]:
        abort(403)
    # Delete image file
    filepath = os.path.join(app.config["UPLOAD_FOLDER"], filename)
    if os.path.exists(filepath):
        os.remove(filepath)
    # Delete comments, likes, post
    query_db("DELETE FROM comments WHERE post_id = ?", (post_id,), commit=True)
    query_db("DELETE FROM likes WHERE post_id = ?", (post_id,), commit=True)
    query_db("DELETE FROM posts WHERE id = ?", (post_id,), commit=True)
    return redirect(url_for("profile", username=session.get("username")))

# ---------- Download ----------
@app.route("/download/<int:post_id>")
def download(post_id):
    row = query_db("SELECT filename FROM posts WHERE id = ?", (post_id,), one=True)
    if not row:
        abort(404)
    filename = row[0]
    return redirect(url_for("uploaded_file", filename=filename))

# ---------- Post Details API ----------
@app.route("/post/<int:post_id>")
def get_post(post_id):
    post = query_db("""SELECT posts.id, posts.filename, posts.title, posts.description, posts.tags, users.username, users.name,
                              (SELECT COUNT(*) FROM likes WHERE post_id = posts.id) as like_count
                       FROM posts JOIN users ON posts.user_id = users.id WHERE posts.id = ?""", (post_id,), one=True)
    if not post:
        return jsonify({"error": "not found"}), 404
    data = {
        "id": post[0],
        "filename": post[1],
        "title": post[2],
        "description": post[3],
        "tags": post[4],
        "username": post[5],
        "name": post[6],
        "like_count": post[7]
    }
    if data["filename"] and os.path.exists(os.path.join(app.config["UPLOAD_FOLDER"], data["filename"])):
        data["url"] = url_for("uploaded_file", filename=data["filename"])
    else:
        data["url"] = "https://via.placeholder.com/1200x800?text=No+Image"
    return jsonify(data)

# ---------- Profile ----------
@app.route("/user/<username>")
def profile(username):
    user = get_user_by_username(username)
    if not user:
        return "User not found", 404
    uploads_raw = query_db("SELECT id, filename, title FROM posts WHERE user_id = ? ORDER BY created_at DESC", (user[0],))
    uploads = []
    for u in (uploads_raw or []):
        uid, filename, title = u
        if filename and os.path.exists(os.path.join(app.config["UPLOAD_FOLDER"], filename)):
            url = url_for("uploaded_file", filename=filename)
        else:
            url = "https://via.placeholder.com/800x600?text=No+Image"
        uploads.append({"id": uid, "url": url, "title": title})
    liked_raw = query_db("""SELECT posts.id, posts.filename, posts.title, users.username FROM posts
                        JOIN likes ON posts.id = likes.post_id
                        JOIN users ON posts.user_id = users.id
                        WHERE likes.user_id = ?""", (user[0],))
    liked = []
    for l in (liked_raw or []):
        pid, filename, title, uname = l
        if filename and os.path.exists(os.path.join(app.config["UPLOAD_FOLDER"], filename)):
            url = url_for("uploaded_file", filename=filename)
        else:
            url = "https://via.placeholder.com/800x600?text=No+Image"
        liked.append({"id": pid, "url": url, "title": title, "username": uname})
    return render_template("profile.html", profile_user=user, uploads=uploads, liked=liked, user=session.get("user_name"))

# ---------- Run ----------
if __name__ == "__main__":
    init_db()
    app.run(debug=True)
