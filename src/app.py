import sqlite3
import hashlib
import os
import secrets
from flask import Flask, request, jsonify

app = Flask(__name__)
DB_PATH = os.path.join(os.path.dirname(__file__), 'legacy.db')

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def hash_legacy(password):
    salt = b"salty_enterprise_123"
    return hashlib.sha1(salt + password.encode()).hexdigest()

@app.route('/api/login', methods=['POST'])
def login():
    data = request.json
    username = data.get('username')
    password = data.get('password')

    if not username or not password:
        return jsonify({"error": "Missing credentials"}), 400

    conn = get_db()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    if user:
        # VULNERABILITY 1: Weak legacy hashing
        if user['password_hash'] == hash_legacy(password):
            # VULNERABILITY 2: Stateful, unencrypted session tokens in DB
            token = secrets.token_hex(16)
            conn.execute("INSERT INTO sessions (session_token, username, expires_at) VALUES (?, ?, datetime('now', '+1 day'))", 
                         (token, username))
            conn.commit()
            return jsonify({"message": "Logged in", "token": token})

    return jsonify({"error": "Invalid credentials"}), 401

@app.route('/api/data', methods=['GET'])
def get_data():
    auth_header = request.headers.get('Authorization')
    if not auth_header or not auth_header.startswith("Bearer "):
        return jsonify({"error": "Unauthorized"}), 401
    
    token = auth_header.split(" ")[1]
    conn = get_db()
    
    # Check legacy session table
    session = conn.execute("SELECT username FROM sessions WHERE session_token = ? AND expires_at > datetime('now')", (token,)).fetchone()
    
    if not session:
        return jsonify({"error": "Invalid or expired session"}), 401
        
    user = conn.execute("SELECT role FROM users WHERE username = ?", (session['username'],)).fetchone()
    return jsonify({"data": "Secret Enterprise Data", "user": session['username'], "role": user['role']})

if __name__ == '__main__':
    app.run(debug=True, port=5000)
