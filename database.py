import sqlite3
import os
import telegram_bot

DB_PATH = os.path.join(os.path.dirname(__file__), "sentinela.db")

def get_connection():
    """Devuelve una conexión SQLite con acceso por nombre de columna."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    """Crea las tablas iniciales si no existen."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS settings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                password TEXT NOT NULL,
                telegram_token TEXT,
                telegram_chat_id TEXT
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                mac_address TEXT PRIMARY KEY,
                ip_address TEXT,
                vendor TEXT,
                alias TEXT,
                dhcp_fingerprint TEXT,
                os_name TEXT,
                last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS dhcp_cache (
                fingerprint TEXT PRIMARY KEY,
                device_name TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        cursor.execute("""
	    CREATE TABLE IF NOT EXISTS domain_cache (
                domain TEXT PRIMARY KEY,
                is_malicious INTEGER NOT NULL,
                reason TEXT,
                creation_date TEXT,
                checked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
	""")
        conn.commit()

def is_setup_completed() -> bool:
    """Verifica si ya existe una configuración inicial guardada."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM settings LIMIT 1")
        return cursor.fetchone() is not None

def save_quick_setup(username: str, password: str, telegram_token: str = None, telegram_chat_id: str = None):
    """Guarda las credenciales de administrador y de Telegram."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM settings")
        cursor.execute("""
            INSERT INTO settings (username, password, telegram_token, telegram_chat_id)
            VALUES (?, ?, ?, ?)
        """, (
            username.strip(),
            password.strip(),
            telegram_token.strip() if telegram_token else None,
            telegram_chat_id.strip() if telegram_chat_id else None
        ))
        conn.commit()

def get_all_devices() -> list[dict]:
    """Obtiene todos los dispositivos ordenados por su última actividad."""
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM devices ORDER BY last_seen DESC")
        return [dict(row) for row in cursor.fetchall()]

def get_device_by_ip(ip_address: str) -> dict | None:
    """Busca un dispositivo registrado a partir de su dirección IPv4."""
    if not ip_address:
        return None
    with get_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM devices WHERE ip_address = ? LIMIT 1", (ip_address,))
        row = cursor.fetchone()
        return dict(row) if row else None
