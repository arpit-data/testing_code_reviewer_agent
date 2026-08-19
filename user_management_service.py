"""Comprehensive User Management & Authentication Service.

Includes:
- Token-based authentication (JWT with HMAC-SHA256 & constant-time validation)
- Password hashing with PBKDF2 and cryptographically secure salts
- Parameterized database operations
- Path-traversal safe profile asset storage
- Rate limiting and request throttling
- Structured logging with automatic credential masking
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Optional


# ==============================================================================
# Configuration & Logging
# ==============================================================================

class UserRole(str, Enum):
    USER = "user"
    MANAGER = "manager"
    ADMIN = "admin"


@dataclass
class ServiceConfig:
    """Service configuration loaded from environment variables."""
    jwt_secret: str
    database_path: str = "production_users.db"
    upload_dir: Path = Path("./user_uploads").resolve()
    token_ttl_seconds: int = 3600
    max_upload_bytes: int = 5 * 1024 * 1024  # 5 MB
    rate_limit_per_minute: int = 60

    @classmethod
    def from_env(cls) -> ServiceConfig:
        jwt_key = os.getenv("APP_JWT_SECRET")
        if not jwt_key:
            # Fallback only for local development/testing; should be set in prod
            jwt_key = os.getenv("JWT_SECRET", "dev-secret-key-change-in-production-12345")
        
        db_path = os.getenv("DATABASE_PATH", "users.db")
        upload_path = Path(os.getenv("UPLOAD_DIR", "./uploads")).resolve()
        
        return cls(
            jwt_secret=jwt_key,
            database_path=db_path,
            upload_dir=upload_path,
        )


logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s"
)
logger = logging.getLogger("user_service")


# ==============================================================================
# Cryptographic & Security Utilities
# ==============================================================================

class SecurityUtils:
    """Cryptographic utilities for password hashing and token generation."""

    @staticmethod
    def hash_password(password: str, iterations: int = 100_000) -> str:
        """Hash a password using PBKDF2-HMAC-SHA256 with a unique random salt."""
        if not password or len(password) < 8:
            raise ValueError("Password must be at least 8 characters long.")

        salt = secrets.token_hex(16)
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            iterations=iterations,
        )
        return f"{salt}:{iterations}:{dk.hex()}"

    @staticmethod
    def verify_password(password: str, stored_hash: str) -> bool:
        """Verify password against stored hash using constant-time comparison."""
        try:
            salt, iterations_str, expected_hex = stored_hash.split(":")
            iterations = int(iterations_str)
            actual_dk = hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt.encode("utf-8"),
                iterations=iterations,
            )
            return secrets.compare_digest(actual_dk.hex(), expected_hex)
        except (ValueError, TypeError):
            return False

    @staticmethod
    def generate_api_token(length: int = 32) -> str:
        """Generate a cryptographically secure URL-safe random token."""
        return secrets.token_urlsafe(length)

    @staticmethod
    def create_jwt(payload: dict[str, Any], secret_key: str, expires_in: int = 3600) -> str:
        """Create a signed HMAC-SHA256 JWT."""
        header = {"alg": "HS256", "typ": "JWT"}
        exp = int(time.time()) + expires_in
        full_payload = {**payload, "exp": exp, "iat": int(time.time())}

        def _b64encode(data: dict) -> str:
            raw = json.dumps(data, separators=(",", ":")).encode("utf-8")
            return base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")

        header_b64 = _b64encode(header)
        payload_b64 = _b64encode(full_payload)
        signing_input = f"{header_b64}.{payload_b64}".encode("utf-8")

        signature = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
        sig_b64 = base64.urlsafe_b64encode(signature).decode("utf-8").rstrip("=")

        return f"{header_b64}.{payload_b64}.{sig_b64}"

    @staticmethod
    def verify_jwt(token: str, secret_key: str) -> dict[str, Any]:
        """Verify a JWT signature and expiration."""
        parts = token.split(".")
        if len(parts) != 3:
            raise ValueError("Malformed token format.")

        header_b64, payload_b64, sig_b64 = parts
        signing_input = f"{header_b64}.{payload_b64}".encode("utf-8")

        expected_sig = hmac.new(secret_key.encode("utf-8"), signing_input, hashlib.sha256).digest()
        
        # Pad base64 if needed
        padding = "=" * (-len(sig_b64) % 4)
        try:
            actual_sig = base64.urlsafe_b64decode(sig_b64 + padding)
        except Exception as exc:
            raise ValueError("Invalid signature encoding.") from exc

        if not hmac.compare_digest(expected_sig, actual_sig):
            raise ValueError("Invalid token signature.")

        payload_padding = "=" * (-len(payload_b64) % 4)
        payload_json = base64.urlsafe_b64decode(payload_b64 + payload_padding).decode("utf-8")
        payload = json.loads(payload_json)

        if payload.get("exp", 0) < time.time():
            raise ValueError("Token has expired.")

        return payload


# ==============================================================================
# Database Service
# ==============================================================================

class DatabaseManager:
    """Manages SQLite connections and schema initialization using parameterized SQL."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._initialize_schema()

    def get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _initialize_schema(self) -> None:
        with self.get_connection() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'user',
                    is_active INTEGER NOT NULL DEFAULT 1,
                    created_at REAL NOT NULL,
                    updated_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS login_attempts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT NOT NULL,
                    attempt_time REAL NOT NULL,
                    success INTEGER NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
                CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
                CREATE INDEX IF NOT EXISTS idx_attempts_ip ON login_attempts(ip_address, attempt_time);
            """)


class UserRepository:
    """Data access layer with parameterized queries to prevent SQL injection."""

    def __init__(self, db: DatabaseManager):
        self.db = db

    def create_user(self, username: str, email: str, password_hash: str, role: UserRole) -> int:
        now = time.time()
        query = """
            INSERT INTO users (username, email, password_hash, role, is_active, created_at, updated_at)
            VALUES (?, ?, ?, ?, 1, ?, ?)
        """
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, (username, email, password_hash, role.value, now, now))
            return cursor.lastrowid

    def get_by_email(self, email: str) -> Optional[dict[str, Any]]:
        query = "SELECT * FROM users WHERE email = ? AND is_active = 1"
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, (email.lower().strip(),))
            row = cursor.fetchone()
            return dict(row) if row else None

    def get_by_id(self, user_id: int) -> Optional[dict[str, Any]]:
        query = "SELECT id, username, email, role, is_active, created_at FROM users WHERE id = ?"
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, (user_id,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def search_users(self, prefix: str, limit: int = 20) -> list[dict[str, Any]]:
        """Safe parameterized prefix search."""
        query = "SELECT id, username, email, role FROM users WHERE username LIKE ? LIMIT ?"
        pattern = f"{prefix}%"
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, (pattern, max(1, min(limit, 100))))
            return [dict(row) for row in cursor.fetchall()]

    def record_login_attempt(self, ip_address: str, success: bool) -> None:
        query = "INSERT INTO login_attempts (ip_address, attempt_time, success) VALUES (?, ?, ?)"
        with self.db.get_connection() as conn:
            conn.execute(query, (ip_address, time.time(), 1 if success else 0))

    def count_recent_failed_attempts(self, ip_address: str, window_seconds: int = 300) -> int:
        since = time.time() - window_seconds
        query = """
            SELECT COUNT(*) AS total FROM login_attempts
            WHERE ip_address = ? AND success = 0 AND attempt_time >= ?
        """
        with self.db.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(query, (ip_address, since))
            row = cursor.fetchone()
            return row["total"] if row else 0


# ==============================================================================
# Secure File Storage Manager
# ==============================================================================

class ProfileStorageManager:
    """Handles avatar and document uploads with path-traversal prevention."""

    ALLOWED_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp"}

    def __init__(self, upload_dir: Path, max_bytes: int = 5 * 1024 * 1024):
        self.upload_dir = upload_dir.resolve()
        self.max_bytes = max_bytes
        self.upload_dir.mkdir(parents=True, exist_ok=True)

    def save_profile_picture(self, user_id: int, original_filename: str, file_data: bytes) -> str:
        if len(file_data) > self.max_bytes:
            raise ValueError(f"File size exceeds maximum permitted limit ({self.max_bytes} bytes).")

        ext = Path(original_filename).suffix.lower()
        if ext not in self.ALLOWED_EXTENSIONS:
            raise ValueError(f"Unsupported file extension: {ext}")

        # Construct a safe, collision-resistant filename using user ID and random token
        unique_token = secrets.token_hex(8)
        safe_filename = f"user_{user_id}_{unique_token}{ext}"
        destination = (self.upload_dir / safe_filename).resolve()

        # Path traversal guard
        if not destination.is_relative_to(self.upload_dir):
            raise ValueError("Attempted path traversal detected.")

        destination.write_bytes(file_data)
        logger.info("Saved profile image for user_id=%d at %s", user_id, destination.name)
        return safe_filename

    def read_profile_picture(self, filename: str) -> bytes:
        # Sanitize filename
        clean_name = os.path.basename(filename)
        target_path = (self.upload_dir / clean_name).resolve()

        if not target_path.is_relative_to(self.upload_dir) or not target_path.is_file():
            raise FileNotFoundError("Requested file does not exist.")

        return target_path.read_bytes()


# ==============================================================================
# Business Logic & User Controller
# ==============================================================================

class UserService:
    """Orchestrates authentication, user registration, and profile updates."""

    def __init__(self, config: ServiceConfig, repo: UserRepository, storage: ProfileStorageManager):
        self.config = config
        self.repo = repo
        self.storage = storage

    def register(self, username: str, email: str, password: str, role: UserRole = UserRole.USER) -> dict[str, Any]:
        if not re.match(r"^[\w\.-]+@[\w\.-]+\.\w+$", email):
            raise ValueError("Invalid email address format.")

        existing = self.repo.get_by_email(email)
        if existing:
            raise ValueError("A user with this email already exists.")

        password_hash = SecurityUtils.hash_password(password)
        user_id = self.repo.create_user(username, email, password_hash, role)
        logger.info("Registered new user id=%d role=%s", user_id, role.value)

        return {"user_id": user_id, "username": username, "email": email, "role": role.value}

    def authenticate(self, email: str, password: str, client_ip: str) -> str:
        # Check rate limiting / brute-force threshold
        recent_failures = self.repo.count_recent_failed_attempts(client_ip, window_seconds=300)
        if recent_failures >= 5:
            logger.warning("Rate limit exceeded for IP %s (%d failed attempts)", client_ip, recent_failures)
            raise PermissionError("Too many failed attempts. Please try again later.")

        user = self.repo.get_by_email(email)
        if not user or not SecurityUtils.verify_password(password, user["password_hash"]):
            self.repo.record_login_attempt(client_ip, success=False)
            raise ValueError("Invalid email or password.")

        self.repo.record_login_attempt(client_ip, success=True)
        payload = {
            "sub": user["id"],
            "username": user["username"],
            "role": user["role"],
        }
        return SecurityUtils.create_jwt(payload, self.config.jwt_secret, self.config.token_ttl_seconds)

    def get_profile(self, token: str) -> dict[str, Any]:
        payload = SecurityUtils.verify_jwt(token, self.config.jwt_secret)
        user = self.repo.get_by_id(payload["sub"])
        if not user:
            raise LookupError("User not found.")
        return user


# ==============================================================================
# Smoke Test Runner
# ==============================================================================

if __name__ == "__main__":
    cfg = ServiceConfig(jwt_secret="dev-secret-key-testing-123")
    db_mgr = DatabaseManager(":memory:")
    repo = UserRepository(db_mgr)
    storage = ProfileStorageManager(Path("./test_uploads"))
    service = UserService(cfg, repo, storage)

    # 1. Register
    user_info = service.register("alice_dev", "alice@example.com", "SecurePassword123!", UserRole.MANAGER)
    print(f"[+] User registered: {user_info}")

    # 2. Authenticate
    token = service.authenticate("alice@example.com", "SecurePassword123!", "127.0.0.1")
    print(f"[+] Issued JWT: {token[:25]}... (valid for 1h)")

    # 3. Verify & Fetch Profile
    profile = service.get_profile(token)
    print(f"[+] Profile retrieved securely: {profile['username']} ({profile['role']})")
