"""
SecureEye - Backend API
FastAPI server handling auth, scanning, and reports
"""
from fastapi import FastAPI, HTTPException, Depends, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel
from typing import Optional
import uvicorn, os, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from auth import AuthService
from scanner import ScanService
from database import Database
from reporter import ReportService

app = FastAPI(title="SecureEye API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

db  = Database()
auth_svc   = AuthService(db)
scan_svc   = ScanService()
report_svc = ReportService()

# ── Serve frontend ──────────────────────────────────────────────
frontend_path = os.path.join(os.path.dirname(__file__), "..", "frontend")
if os.path.exists(frontend_path):
    app.mount("/static", StaticFiles(directory=frontend_path), name="static")

@app.get("/")
def serve_frontend():
    index = os.path.join(frontend_path, "index.html")
    if os.path.exists(index):
        return FileResponse(index)
    return {"message": "SecureEye API running"}

# ── Models ──────────────────────────────────────────────────────
class RegisterModel(BaseModel):
    username: str
    password: str
    email: str

class LoginModel(BaseModel):
    username: str
    password: str

class FaceVerifyModel(BaseModel):
    token: str
    image_b64: str

class ScanModel(BaseModel):
    token: str
    target: str
    port_range: str = "1-1024"
    scan_type: str  = "basic"

class ReportModel(BaseModel):
    token: str
    scan_id: int
    notes: str = ""

# ── Auth Routes ─────────────────────────────────────────────────
@app.post("/api/register")
def register(data: RegisterModel):
    result = auth_svc.register(data.username, data.password, data.email)
    if not result["success"]:
        raise HTTPException(400, result["error"])
    return result

@app.post("/api/login")
def login(data: LoginModel):
    result = auth_svc.login(data.username, data.password)
    if not result["success"]:
        raise HTTPException(401, result["error"])
    return result

@app.post("/api/face/register")
async def face_register(token: str, file: UploadFile = File(...)):
    user = auth_svc.verify_token(token)
    if not user:
        raise HTTPException(401, "Invalid token")
    img_bytes = await file.read()
    result = auth_svc.register_face(user["id"], img_bytes)
    return result

@app.post("/api/face/verify")
def face_verify(data: FaceVerifyModel):
    user = auth_svc.verify_token(data.token)
    if not user:
        raise HTTPException(401, "Invalid token")
    result = auth_svc.verify_face(user["id"], data.image_b64)
    return result

@app.get("/api/face/status")
def face_status(token: str):
    user = auth_svc.verify_token(token)
    if not user:
        raise HTTPException(401, "Invalid token")
    has_face = auth_svc.has_face_registered(user["id"])
    return {"has_face": has_face, "username": user["username"]}

# ── Scan Routes ─────────────────────────────────────────────────
@app.post("/api/scan/start")
def start_scan(data: ScanModel):
    user = auth_svc.verify_token(data.token)
    if not user:
        raise HTTPException(401, "Invalid token")
    result = scan_svc.run_scan(
        user_id=user["id"],
        target=data.target,
        port_range=data.port_range,
        scan_type=data.scan_type,
        db=db,
    )
    return result

@app.get("/api/scan/history")
def scan_history(token: str):
    user = auth_svc.verify_token(token)
    if not user:
        raise HTTPException(401, "Invalid token")
    history = db.get_scan_history(user["id"])
    return {"history": history}

@app.get("/api/scan/{scan_id}")
def get_scan(scan_id: int, token: str):
    user = auth_svc.verify_token(token)
    if not user:
        raise HTTPException(401, "Invalid token")
    scan = db.get_scan(scan_id, user["id"])
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan

@app.get("/api/dashboard/stats")
def dashboard_stats(token: str):
    user = auth_svc.verify_token(token)
    if not user:
        raise HTTPException(401, "Invalid token")
    stats = db.get_user_stats(user["id"])
    return stats

# ── Report Routes ────────────────────────────────────────────────
@app.post("/api/report/generate")
def generate_report(data: ReportModel):
    user = auth_svc.verify_token(data.token)
    if not user:
        raise HTTPException(401, "Invalid token")
    scan = db.get_scan(data.scan_id, user["id"])
    if not scan:
        raise HTTPException(404, "Scan not found")
    path = report_svc.generate_pdf(scan, user, data.notes)
    return {"success": True, "path": path, "filename": os.path.basename(path)}

@app.get("/api/report/download/{filename}")
def download_report(filename: str, token: str):
    user = auth_svc.verify_token(token)
    if not user:
        raise HTTPException(401, "Invalid token")
    path = os.path.join("reports", filename)
    if not os.path.exists(path):
        raise HTTPException(404, "Report not found")
    return FileResponse(path, media_type="application/pdf", filename=filename)

if __name__ == "__main__":
    print("\n" + "="*50)
    print("  SecureEye - Security Audit Platform")
    print("  Open http://localhost:8000 in your browser")
    print("="*50 + "\n")
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
