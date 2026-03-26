import sqlite3
import hashlib
import os

def hash_legacy(password):
    # Legacy system used SHA1 with a hardcoded global salt
    salt = b"salty_enterprise_123"
    return hashlib.sha1(salt + password.encode()).hexdigest()

def init():
    db_path = os.path.join(os.path.dirname(__file__), 'legacy.db')
    conn = sqlite3.connect(db_path)
    c = conn.cursor()
    
    c.executescript('''
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS sessions;
        
        CREATE TABLE users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            hash_version INTEGER DEFAULT 1,
            role TEXT NOT NULL
        );
        
        CREATE TABLE sessions (
            session_token TEXT PRIMARY KEY,
            username TEXT NOT NULL,
            expires_at DATETIME NOT NULL
        );
    ''')
    
    # Seed legacy users
    c.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", 
              ("admin", hash_legacy("supersecret"), "admin"))
    c.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)", 
              ("john", hash_legacy("password123"), "employee"))
    
    # Seed an active legacy session for John
    c.execute("INSERT INTO sessions (session_token, username, expires_at) VALUES (?, ?, datetime('now', '+1 day'))",
              ("legacy_token_abc123", "john"))
              
    conn.commit()
    conn.close()
    print("Database initialized.")

if __name__ == '__main__':
    init()
