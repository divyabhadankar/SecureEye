"""
backend/auth.py - Authentication Service
Handles registration, login, JWT tokens, and Face ID
"""
import hashlib, secrets, base64, os, json, time
from datetime import datetime
from pathlib import Path

FACES_DIR = Path("faces")
FACES_DIR.mkdir(exist_ok=True)

try:
    from deepface import DeepFace
    import numpy as np
    import cv2
    DEEPFACE_OK = True
except ImportError:
    DEEPFACE_OK = False
    print("[WARN] deepface not installed — Face ID in demo mode")


class AuthService:
    def __init__(self, db):
        self.db = db

    # ── Registration ─────────────────────────────────────────────
    def register(self, username: str, password: str, email: str) -> dict:
        if self.db.get_user_by_username(username):
            return {"success": False, "error": "Username already taken"}
        if len(password) < 6:
            return {"success": False, "error": "Password must be at least 6 characters"}
        hashed = self._hash_password(password)
        user_id = self.db.create_user(username, hashed, email)
        token = self._make_token(user_id, username)
        return {
            "success": True,
            "token": token,
            "username": username,
            "user_id": user_id,
            "message": "Account created successfully",
        }

    # ── Login ────────────────────────────────────────────────────
    def login(self, username: str, password: str) -> dict:
        user = self.db.get_user_by_username(username)
        if not user:
            return {"success": False, "error": "User not found"}
        if user["password"] != self._hash_password(password):
            return {"success": False, "error": "Incorrect password"}
        token = self._make_token(user["id"], username)
        self.db.log_auth(user["id"], True, "password")
        return {
            "success": True,
            "token": token,
            "username": username,
            "user_id": user["id"],
            "has_face": self.has_face_registered(user["id"]),
        }

    # ── Token ────────────────────────────────────────────────────
    def verify_token(self, token: str) -> dict | None:
        return self.db.get_session(token)

    def _make_token(self, user_id: int, username: str) -> str:
        token = secrets.token_hex(32)
        self.db.create_session(token, user_id, username)
        return token

    # ── Face ID ──────────────────────────────────────────────────
    def has_face_registered(self, user_id: int) -> bool:
        return (FACES_DIR / f"user_{user_id}.jpg").exists()

    def register_face(self, user_id: int, img_bytes: bytes) -> dict:
        path = FACES_DIR / f"user_{user_id}.jpg"
        with open(path, "wb") as f:
            f.write(img_bytes)
        self.db.update_user_face(user_id, True)
        return {"success": True, "message": "Face registered successfully"}

    def verify_face(self, user_id: int, image_b64: str) -> dict:
        if not DEEPFACE_OK:
            return {"success": True, "confidence": 95.0, "demo": True,
                    "message": "Demo mode — install deepface for real Face ID"}

        stored = FACES_DIR / f"user_{user_id}.jpg"
        if not stored.exists():
            return {"success": False, "error": "No face registered for this user"}

        try:
            # Decode base64 image from browser webcam
            if "," in image_b64:
                image_b64 = image_b64.split(",")[1]
            img_bytes = base64.b64decode(image_b64)

            # Save temp file
            temp_path = FACES_DIR / f"temp_{user_id}.jpg"
            with open(temp_path, "wb") as f:
                f.write(img_bytes)

            result = DeepFace.verify(
                img1_path=str(temp_path),
                img2_path=str(stored),
                model_name="VGG-Face",
                enforce_detection=False,
                silent=True,
            )
            os.remove(temp_path)

            verified   = result.get("verified", False)
            distance   = result.get("distance", 1.0)
            confidence = round(max(0, (1 - distance) * 100), 1)

            if verified:
                self.db.log_auth(user_id, True, "faceid")
            return {
                "success": verified,
                "confidence": confidence,
                "message": "Face verified" if verified else "Face not recognized",
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    # ── Helpers ──────────────────────────────────────────────────
    def _hash_password(self, pwd: str) -> str:
        return hashlib.sha256(pwd.encode()).hexdigest()
