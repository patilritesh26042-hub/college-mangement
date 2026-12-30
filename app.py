import os, secrets, sqlite3
from functools import wraps
from flask import Flask, g, render_template, request, redirect, url_for, session, flash, abort
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
DB = os.path.join(app.root_path, "db.sqlite")
DEPTS = ["CSE", "ISE", "ECE", "EEE", "ME", "CV"]
SEMS = list(range(1, 9))
FIELDS = ["usn", "name", "department", "semester", "email", "phone"]
PER_PAGE = 8


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    if "db" in g:
        g.pop("db").close()


def init_db():
    con = db()
    con.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        username TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS students(
        id INTEGER PRIMARY KEY, usn TEXT UNIQUE NOT NULL, name TEXT NOT NULL,
        department TEXT NOT NULL, semester INTEGER NOT NULL, email TEXT, phone TEXT);
    """)
    if not con.execute("SELECT 1 FROM users").fetchone():
        for user, pw, role in [("admin", "admin123", "admin"), ("student", "student123", "student")]:
            con.execute("INSERT INTO users VALUES(?,?,?)", (user, generate_password_hash(pw), role))
        names = ["Asha Patil", "Ravi Kulkarni", "Priya Shetty", "Kiran Naik", "Sneha Rao", "Arjun Desai"]
        for i in range(30):
            d = DEPTS[i % 6]
            con.execute("INSERT OR IGNORE INTO students(usn,name,department,semester,email,phone) "
                        "VALUES(?,?,?,?,?,?)",
                        (f"DEMO{d}{i+1:03}", names[(i + i // 6) % 6], d, i % 8 + 1,
                         f"demo{i+1}@example.com", ""))
    con.commit()


@app.before_request
def guard():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400, "Form expired. Reload the page and try again.")
    if request.endpoint not in ("login", "static") and "user" not in session:
        return redirect(url_for("login"))


def admin_only(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get("role") != "admin":
            abort(403, "Only an admin can do this.")
        return view(*args, **kwargs)
    return wrapped


def get_student(sid):
    return db().execute("SELECT * FROM students WHERE id=?", (sid,)).fetchone() or abort(404)


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        u = db().execute("SELECT * FROM users WHERE username=?",
                         (request.form.get("username", ""),)).fetchone()
        if u and check_password_hash(u["password"], request.form.get("password", "")):
            session.clear()
            session.update(user=u["username"], role=u["role"])
            return redirect(url_for("home"))
        flash("Wrong username or password.")
    return render_template("login.html")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
def home():
    return render_template("home.html")


@app.route("/students")
def index():
    q = request.args.get("q", "").strip()
    dept = request.args.get("department", "")
    sem = request.args.get("semester", type=int)
    where, params = ["1=1"], []
    if q:
        where.append("(instr(lower(name), lower(?)) OR instr(lower(usn), lower(?)))")
        params += [q, q]
    if dept:
        where.append("department=?")
        params.append(dept)
    if sem:
        where.append("semester=?")
        params.append(sem)
    clause = " WHERE " + " AND ".join(where)
    total = db().execute("SELECT COUNT(*) FROM students" + clause, params).fetchone()[0]
    pages = max(1, -(-total // PER_PAGE))
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = db().execute(f"SELECT * FROM students{clause} ORDER BY usn LIMIT ? OFFSET ?",
                        params + [PER_PAGE, (page - 1) * PER_PAGE]).fetchall()
    args = {k: v for k, v in request.args.items() if k != "page" and v}
    return render_template("index.html", rows=rows, total=total, page=page, pages=pages,
                           args=args, depts=DEPTS, sems=SEMS)


@app.route("/dashboard")
def dashboard():
    def counts(column, keys):
        found = dict(db().execute(f"SELECT {column}, COUNT(*) FROM students GROUP BY {column}").fetchall())
        return [found.get(k, 0) for k in keys]
    by_dept, by_sem = counts("department", DEPTS), counts("semester", SEMS)
    return render_template("dashboard.html", depts=DEPTS, sems=SEMS,
                           by_dept=by_dept, by_sem=by_sem, total=sum(by_dept))


@app.route("/view/<int:sid>")
def view(sid):
    return render_template("view.html", s=get_student(sid))


def save_form(template, sid=None):
    s = dict(get_student(sid)) if sid else {}
    if request.method == "POST":
        s = {f: request.form.get(f, "").strip() for f in FIELDS}
        s["usn"] = s["usn"].upper()
        if not (s["usn"] and s["name"] and s["department"] in DEPTS
                and s["semester"] in map(str, SEMS)):
            flash("Enter USN, name, department and semester.")
        else:
            values = [s[f] for f in FIELDS]
            try:
                with db():
                    if sid:
                        db().execute("UPDATE students SET " + ",".join(f + "=?" for f in FIELDS)
                                     + " WHERE id=?", values + [sid])
                    else:
                        db().execute(f"INSERT INTO students({','.join(FIELDS)}) VALUES(?,?,?,?,?,?)", values)
                flash("Student saved.")
                return redirect(url_for("index"))
            except sqlite3.IntegrityError:
                flash("That USN already exists.")
    return render_template(template, s=s, depts=DEPTS, sems=SEMS)


@app.route("/add", methods=["GET", "POST"])
@admin_only
def add():
    return save_form("add.html")


@app.route("/update/<int:sid>", methods=["GET", "POST"])
@admin_only
def update(sid):
    return save_form("update.html", sid)


@app.route("/delete/<int:sid>", methods=["GET", "POST"])
@admin_only
def delete(sid):
    s = get_student(sid)
    if request.method == "POST":
        with db():
            db().execute("DELETE FROM students WHERE id=?", (sid,))
        flash("Student deleted.")
        return redirect(url_for("index"))
    return render_template("delete.html", s=s)


with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run()