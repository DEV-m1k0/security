import os
import platform
import sqlite3
from functools import wraps
from flask import (
    Flask, request, session, redirect, url_for,
    render_template, send_file, jsonify, flash, g
)

app = Flask(__name__)
app.secret_key = 'supersecret123'
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'uploads')
app.config['DATABASE'] = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'vulnlab.db')


# ──────────────────────────────────────────────
# Database helpers
# ──────────────────────────────────────────────

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exception):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password TEXT NOT NULL,
            email TEXT,
            full_name TEXT,
            bio TEXT,
            role TEXT DEFAULT 'user',
            avatar TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS notes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            title TEXT,
            content TEXT,
            is_public INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            level TEXT,
            source TEXT,
            message TEXT,
            ip_address TEXT
        );
        CREATE TABLE IF NOT EXISTS files (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            filename TEXT NOT NULL,
            stored_name TEXT NOT NULL,
            uploaded_by INTEGER,
            upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            file_size INTEGER
        );
        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT
        );
    ''')

    existing = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if existing == 0:
        db.execute("INSERT INTO users (username, password, email, full_name, bio, role) VALUES (?, ?, ?, ?, ?, ?)",
                   ('admin', 'admin123', 'admin@vulnlab.local', 'Administrator', 'System administrator account', 'admin'))
        db.execute("INSERT INTO users (username, password, email, full_name, bio, role) VALUES (?, ?, ?, ?, ?, ?)",
                   ('user', 'password', 'user@vulnlab.local', 'Test User', 'Regular test account', 'user'))
        db.execute("INSERT INTO users (username, password, email, full_name, bio, role) VALUES (?, ?, ?, ?, ?, ?)",
                   ('john', 'john2024', 'john@example.com', 'John Smith', 'Marketing department', 'user'))

        db.execute("INSERT INTO notes (user_id, title, content, is_public) VALUES (?, ?, ?, ?)",
                   (1, 'System Maintenance', 'Scheduled maintenance on Sunday 2:00 AM. All services will be unavailable.', 1))
        db.execute("INSERT INTO notes (user_id, title, content, is_public) VALUES (?, ?, ?, ?)",
                   (1, 'API Keys (CONFIDENTIAL)', 'Production API key: sk-prod-a8f3k2m9x7n4b1c6\nStaging API key: sk-stage-z2y5w8v1t4r7q0p3', 0))
        db.execute("INSERT INTO notes (user_id, title, content, is_public) VALUES (?, ?, ?, ?)",
                   (2, 'Meeting Notes', 'Discussed Q2 roadmap. Need to update security policy by end of month.', 1))

        db.execute("INSERT INTO logs (level, source, message, ip_address) VALUES (?, ?, ?, ?)",
                   ('INFO', 'auth', 'User admin logged in successfully', '192.168.1.100'))
        db.execute("INSERT INTO logs (level, source, message, ip_address) VALUES (?, ?, ?, ?)",
                   ('WARNING', 'auth', 'Failed login attempt for user root', '10.0.0.55'))
        db.execute("INSERT INTO logs (level, source, message, ip_address) VALUES (?, ?, ?, ?)",
                   ('ERROR', 'system', 'Database backup failed: disk full', '127.0.0.1'))
        db.execute("INSERT INTO logs (level, source, message, ip_address) VALUES (?, ?, ?, ?)",
                   ('INFO', 'file', 'File report_q1.pdf uploaded by admin', '192.168.1.100'))
        db.execute("INSERT INTO logs (level, source, message, ip_address) VALUES (?, ?, ?, ?)",
                   ('WARNING', 'system', 'High memory usage detected: 92%', '127.0.0.1'))
        db.execute("INSERT INTO logs (level, source, message, ip_address) VALUES (?, ?, ?, ?)",
                   ('INFO', 'auth', 'New user registered: john', '203.0.113.42'))

        db.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", ('site_name', 'VulnLab Admin'))
        db.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", ('maintenance_mode', 'off'))
        db.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", ('debug_mode', 'on'))
        db.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", ('max_upload_size', '10MB'))
        db.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)", ('session_timeout', '3600'))

    db.commit()


with app.app_context():
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    init_db()


# ──────────────────────────────────────────────
# Auth decorator (VULN: only checks login, not role)
# ──────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


# ──────────────────────────────────────────────
# Routes
# ──────────────────────────────────────────────

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


# ─── VULN #1: SQL Injection (auth bypass) + VULN #9: Broken Auth (plaintext passwords) ───

@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')

        db = get_db()
        query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
        try:
            user = db.execute(query).fetchone()
        except Exception as e:
            error = f"Database error: {e}"
            return render_template('login.html', error=error)

        if user:
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']

            db.execute("INSERT INTO logs (level, source, message, ip_address) VALUES (?, ?, ?, ?)",
                       ('INFO', 'auth', f"User {user['username']} logged in successfully", request.remote_addr))
            db.commit()

            return redirect(url_for('dashboard'))
        else:
            error = 'Invalid username or password'

            db.execute("INSERT INTO logs (level, source, message, ip_address) VALUES (?, ?, ?, ?)",
                       ('WARNING', 'auth', f"Failed login attempt for user {username}", request.remote_addr))
            db.commit()

    return render_template('login.html', error=error)


@app.route('/register', methods=['GET', 'POST'])
def register():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        email = request.form.get('email', '')
        full_name = request.form.get('full_name', '')

        if not username or not password:
            error = 'Username and password are required'
        else:
            db = get_db()
            existing = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
            if existing:
                error = 'Username already exists'
            else:
                db.execute("INSERT INTO users (username, password, email, full_name, role) VALUES (?, ?, ?, ?, ?)",
                           (username, password, email, full_name, 'user'))
                db.commit()

                db.execute("INSERT INTO logs (level, source, message, ip_address) VALUES (?, ?, ?, ?)",
                           ('INFO', 'auth', f"New user registered: {username}", request.remote_addr))
                db.commit()

                flash('Registration successful! Please log in.', 'success')
                return redirect(url_for('login'))

    return render_template('register.html', error=error)


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ─── VULN #11: Broken Access Control (no role check) ───

@app.route('/dashboard')
@login_required
def dashboard():
    db = get_db()
    total_users = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    total_notes = db.execute("SELECT COUNT(*) FROM notes").fetchone()[0]
    total_files = db.execute("SELECT COUNT(*) FROM files").fetchone()[0]
    total_logs = db.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
    recent_logs = db.execute("SELECT * FROM logs ORDER BY timestamp DESC LIMIT 5").fetchall()
    return render_template('dashboard.html',
                           total_users=total_users,
                           total_notes=total_notes,
                           total_files=total_files,
                           total_logs=total_logs,
                           recent_logs=recent_logs)


# ─── VULN #5: IDOR + VULN #3: Stored XSS + VULN #11: Broken Access Control ───

@app.route('/users')
@login_required
def users():
    db = get_db()
    all_users = db.execute("SELECT * FROM users ORDER BY id").fetchall()
    return render_template('users.html', users=all_users)


@app.route('/user/<int:user_id>')
@login_required
def view_user(user_id):
    db = get_db()
    user = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        flash('User not found', 'error')
        return redirect(url_for('users'))
    user_notes = db.execute("SELECT * FROM notes WHERE user_id=? ORDER BY created_at DESC", (user_id,)).fetchall()
    return render_template('user_edit.html', user=user, user_notes=user_notes, viewing=True)


@app.route('/user/<int:user_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_user(user_id):
    db = get_db()
    if request.method == 'POST':
        full_name = request.form.get('full_name', '')
        email = request.form.get('email', '')
        bio = request.form.get('bio', '')
        role = request.form.get('role', 'user')
        db.execute("UPDATE users SET full_name=?, email=?, bio=?, role=? WHERE id=?",
                   (full_name, email, bio, role, user_id))
        db.commit()
        flash('User updated successfully', 'success')
        return redirect(url_for('view_user', user_id=user_id))

    user = db.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()
    if not user:
        flash('User not found', 'error')
        return redirect(url_for('users'))
    return render_template('user_edit.html', user=user, viewing=False)


@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    db = get_db()
    if request.method == 'POST':
        full_name = request.form.get('full_name', '')
        email = request.form.get('email', '')
        bio = request.form.get('bio', '')
        db.execute("UPDATE users SET full_name=?, email=?, bio=? WHERE id=?",
                   (full_name, email, bio, session['user_id']))
        db.commit()
        flash('Profile updated successfully', 'success')

    user = db.execute("SELECT * FROM users WHERE id=?", (session['user_id'],)).fetchone()
    return render_template('profile.html', user=user)


# ─── VULN #2: SQL Injection (UNION) + VULN #4: Reflected XSS ───

@app.route('/search')
@login_required
def search():
    q = request.args.get('q', '')
    results = []
    if q:
        db = get_db()
        query = f"SELECT id, username, email, full_name FROM users WHERE username LIKE '%{q}%' OR full_name LIKE '%{q}%' OR email LIKE '%{q}%'"
        try:
            results = db.execute(query).fetchall()
        except Exception as e:
            flash(f'Search error: {e}', 'error')
    return render_template('search.html', query=q, results=results)


# ─── VULN #3: Stored XSS (notes) + VULN #5: IDOR ───

@app.route('/notes')
@login_required
def notes():
    db = get_db()
    all_notes = db.execute("""
        SELECT notes.*, users.username
        FROM notes
        LEFT JOIN users ON notes.user_id = users.id
        ORDER BY notes.created_at DESC
    """).fetchall()
    return render_template('notes.html', notes=all_notes)


@app.route('/notes/new', methods=['GET', 'POST'])
@login_required
def new_note():
    if request.method == 'POST':
        title = request.form.get('title', '')
        content = request.form.get('content', '')
        is_public = 1 if request.form.get('is_public') else 0
        db = get_db()
        db.execute("INSERT INTO notes (user_id, title, content, is_public) VALUES (?, ?, ?, ?)",
                   (session['user_id'], title, content, is_public))
        db.commit()
        flash('Note created successfully', 'success')
        return redirect(url_for('notes'))
    return render_template('note_view.html', note=None, editing=True)


@app.route('/notes/<int:note_id>')
@login_required
def view_note(note_id):
    db = get_db()
    note = db.execute("""
        SELECT notes.*, users.username
        FROM notes
        LEFT JOIN users ON notes.user_id = users.id
        WHERE notes.id=?
    """, (note_id,)).fetchone()
    if not note:
        flash('Note not found', 'error')
        return redirect(url_for('notes'))
    return render_template('note_view.html', note=note, editing=False)


@app.route('/notes/<int:note_id>/delete')
@login_required
def delete_note(note_id):
    db = get_db()
    db.execute("DELETE FROM notes WHERE id=?", (note_id,))
    db.commit()
    flash('Note deleted', 'success')
    return redirect(url_for('notes'))


# ─── VULN #12: Insecure File Upload + VULN #7: Path Traversal ───

@app.route('/files')
@login_required
def files():
    db = get_db()
    all_files = db.execute("""
        SELECT files.*, users.username
        FROM files
        LEFT JOIN users ON files.uploaded_by = users.id
        ORDER BY files.upload_date DESC
    """).fetchall()
    return render_template('files.html', files=all_files)


@app.route('/upload', methods=['POST'])
@login_required
def upload():
    file = request.files.get('file')
    if file and file.filename:
        filename = file.filename
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(filepath)
        file_size = os.path.getsize(filepath)

        db = get_db()
        db.execute("INSERT INTO files (filename, stored_name, uploaded_by, file_size) VALUES (?, ?, ?, ?)",
                   (filename, filename, session['user_id'], file_size))
        db.commit()

        db.execute("INSERT INTO logs (level, source, message, ip_address) VALUES (?, ?, ?, ?)",
                   ('INFO', 'file', f"File {filename} uploaded by {session['username']}", request.remote_addr))
        db.commit()

        flash(f'File {filename} uploaded successfully', 'success')
    else:
        flash('No file selected', 'error')
    return redirect(url_for('files'))


@app.route('/download')
@login_required
def download_file():
    filename = request.args.get('file', '')
    if not filename:
        flash('No file specified', 'error')
        return redirect(url_for('files'))
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    try:
        return send_file(filepath, as_attachment=True)
    except Exception as e:
        flash(f'Error downloading file: {e}', 'error')
        return redirect(url_for('files'))


# ─── VULN #6: Command Injection ───

@app.route('/utilities', methods=['GET', 'POST'])
@login_required
def utilities():
    output = ''
    target = ''
    action = 'ping'
    if request.method == 'POST':
        target = request.form.get('target', '')
        action = request.form.get('action', 'ping')

        if target:
            if action == 'ping':
                param = '-n' if platform.system().lower() == 'windows' else '-c'
                cmd = f"ping {param} 4 {target}"
            else:
                cmd = f"nslookup {target}"

            try:
                output = os.popen(cmd).read()
            except Exception as e:
                output = f"Error: {e}"

            db = get_db()
            db.execute("INSERT INTO logs (level, source, message, ip_address) VALUES (?, ?, ?, ?)",
                       ('INFO', 'system', f"Utility {action} executed for target: {target}", request.remote_addr))
            db.commit()

    return render_template('utilities.html', output=output, target=target, action=action)


# ─── VULN #11: Broken Access Control ───

@app.route('/logs')
@login_required
def logs():
    db = get_db()
    level_filter = request.args.get('level', '')
    if level_filter:
        all_logs = db.execute("SELECT * FROM logs WHERE level=? ORDER BY timestamp DESC", (level_filter,)).fetchall()
    else:
        all_logs = db.execute("SELECT * FROM logs ORDER BY timestamp DESC").fetchall()
    return render_template('logs.html', logs=all_logs, level_filter=level_filter)


@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    db = get_db()
    if request.method == 'POST':
        for key in request.form:
            db.execute("UPDATE settings SET value=? WHERE key=?", (request.form[key], key))
        db.commit()
        flash('Settings updated successfully', 'success')

    all_settings = db.execute("SELECT * FROM settings ORDER BY key").fetchall()
    return render_template('settings.html', settings=all_settings)


# ─── VULN #10: Sensitive Data Exposure (API leaks passwords) ───

@app.route('/api/users')
def api_users():
    db = get_db()
    users = db.execute("SELECT * FROM users").fetchall()
    result = []
    for u in users:
        result.append({
            'id': u['id'],
            'username': u['username'],
            'password': u['password'],
            'email': u['email'],
            'full_name': u['full_name'],
            'role': u['role']
        })
    return jsonify(result)


# ──────────────────────────────────────────────
# Run
# ──────────────────────────────────────────────

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
