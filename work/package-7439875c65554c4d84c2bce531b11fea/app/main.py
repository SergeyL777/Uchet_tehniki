import csv
import io
import os
from datetime import datetime
from pathlib import Path
from typing import Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from openpyxl import Workbook, load_workbook
from passlib.context import CryptContext
from sqlalchemy import DateTime, ForeignKey, String, Text, create_engine, func, or_, select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, relationship, sessionmaker
from starlette.middleware.sessions import SessionMiddleware

BASE = Path(__file__).resolve().parent
UPLOADS = Path(os.getenv("UPLOAD_DIR", "/app/uploads" if Path("/app").exists() else BASE.parent / "uploads"))
UPLOADS.mkdir(parents=True, exist_ok=True)
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./inventory.db")
engine = create_engine(DATABASE_URL, pool_pre_ping=True, connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(engine, expire_on_commit=False)
pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")

class Base(DeclarativeBase): pass

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(20), default="viewer")
    active: Mapped[bool] = mapped_column(default=True)

class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(primary_key=True)
    kind: Mapped[str] = mapped_column(String(40), index=True)
    inventory_no: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    serial_no: Mapped[Optional[str]] = mapped_column(String(150), unique=True, nullable=True)
    name: Mapped[str] = mapped_column(String(200), index=True)
    manufacturer: Mapped[Optional[str]] = mapped_column(String(100), nullable=True)
    model: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    status: Mapped[str] = mapped_column(String(40), default="В эксплуатации", index=True)
    department: Mapped[Optional[str]] = mapped_column(String(150), nullable=True, index=True)
    location: Mapped[Optional[str]] = mapped_column(String(200), nullable=True)
    responsible: Mapped[Optional[str]] = mapped_column(String(150), nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(45), nullable=True, unique=True)
    comment: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

class Audit(Base):
    __tablename__ = "audit"
    id: Mapped[int] = mapped_column(primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, index=True)
    username: Mapped[str] = mapped_column(String(80))
    action: Mapped[str] = mapped_column(String(40))
    entity: Mapped[str] = mapped_column(String(40))
    entity_id: Mapped[Optional[int]] = mapped_column(nullable=True)
    details: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

Base.metadata.create_all(engine)

app = FastAPI(title="Инвентаризация ИТ")
ENVIRONMENT = os.getenv("ENVIRONMENT", "development").lower()
SECRET_KEY = os.getenv("SECRET_KEY", "dev-only-change-me")
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true" if ENVIRONMENT == "production" else "false").lower() == "true"
if ENVIRONMENT == "production" and (SECRET_KEY == "dev-only-change-me" or len(SECRET_KEY) < 32):
    raise RuntimeError("SECRET_KEY must be a unique random value of at least 32 characters in production")
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY, same_site="lax", https_only=COOKIE_SECURE, max_age=int(os.getenv("SESSION_MAX_AGE", "28800")))
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")
templates = Jinja2Templates(directory=BASE / "templates")

@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; form-action 'self'; base-uri 'self'"
    if COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

def verify_same_origin(request: Request):
    if request.headers.get("sec-fetch-site") == "cross-site":
        raise HTTPException(403, "Cross-site form submission rejected")
    origin = request.headers.get("origin")
    if origin and origin.rstrip("/") != str(request.base_url).rstrip("/"):
        raise HTTPException(403, "Cross-site form submission rejected")
    referer = request.headers.get("referer")
    if not origin and referer and not referer.startswith(str(request.base_url)):
        raise HTTPException(403, "Cross-site form submission rejected")
    if ENVIRONMENT == "production" and not origin and not referer:
        raise HTTPException(403, "Missing request origin")

def db_session():
    db = SessionLocal()
    try: yield db
    finally: db.close()

def current_user(request: Request, db: Session = Depends(db_session)):
    uid = request.session.get("uid")
    user = db.get(User, uid) if uid else None
    if not user or not user.active: raise HTTPException(401)
    return user

def can_edit(user: User):
    if user.role not in ("admin", "editor"): raise HTTPException(403, "Недостаточно прав")

def audit(db, user, action, entity, entity_id=None, details=None):
    db.add(Audit(username=user.username, action=action, entity=entity, entity_id=entity_id, details=details))

@app.on_event("startup")
def seed_admin():
    with SessionLocal() as db:
        username = os.getenv("ADMIN_USERNAME", "admin")
        admin_password = os.getenv("ADMIN_PASSWORD", "admin")
        if ENVIRONMENT == "production" and (admin_password in {"admin", "change-admin-password"} or len(admin_password) < 12):
            raise RuntimeError("ADMIN_PASSWORD must be changed and contain at least 12 characters in production")
        if not db.scalar(select(User).where(User.username == username)):
            db.add(User(username=username, password_hash=pwd.hash(admin_password), role="admin")); db.commit()

@app.exception_handler(401)
async def unauthorized(request, exc): return RedirectResponse("/login", 303)

@app.get("/health")
def health(): return {"status": "ok"}

@app.get("/login", response_class=HTMLResponse)
def login_page(request: Request): return templates.TemplateResponse("login.html", {"request": request})

@app.post("/login")
def login(request: Request, username: str = Form(), password: str = Form(), db: Session = Depends(db_session)):
    verify_same_origin(request)
    user = db.scalar(select(User).where(User.username == username))
    if not user or not user.active or not pwd.verify(password, user.password_hash):
        return templates.TemplateResponse("login.html", {"request": request, "error": "Неверный логин или пароль"}, status_code=400)
    request.session.clear()
    request.session["uid"] = user.id
    return RedirectResponse("/", 303)

@app.post("/logout")
def logout(request: Request):
    verify_same_origin(request); request.session.clear(); return RedirectResponse("/login", 303)

@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(db_session), user: User = Depends(current_user)):
    total = db.scalar(select(func.count()).select_from(Asset)) or 0
    by_kind = db.execute(select(Asset.kind, func.count()).group_by(Asset.kind).order_by(func.count().desc())).all()
    by_status = db.execute(select(Asset.status, func.count()).group_by(Asset.status)).all()
    recent = db.scalars(select(Audit).order_by(Audit.created_at.desc()).limit(8)).all() if user.role == "admin" else []
    return templates.TemplateResponse("dashboard.html", {"request": request, "user": user, "total": total, "by_kind": by_kind, "by_status": by_status, "recent": recent})

@app.get("/assets", response_class=HTMLResponse)
def assets(request: Request, q: str = "", kind: str = "", status: str = "", db: Session = Depends(db_session), user: User = Depends(current_user)):
    stmt = select(Asset)
    if q:
        like = f"%{q}%"; stmt = stmt.where(or_(Asset.inventory_no.ilike(like), Asset.serial_no.ilike(like), Asset.name.ilike(like), Asset.responsible.ilike(like), Asset.ip_address.ilike(like)))
    if kind: stmt = stmt.where(Asset.kind == kind)
    if status: stmt = stmt.where(Asset.status == status)
    rows = db.scalars(stmt.order_by(Asset.updated_at.desc()).limit(1000)).all()
    kinds = db.scalars(select(Asset.kind).distinct().order_by(Asset.kind)).all()
    statuses = db.scalars(select(Asset.status).distinct().order_by(Asset.status)).all()
    return templates.TemplateResponse("assets.html", {"request": request, "user": user, "assets": rows, "q": q, "kind": kind, "status": status, "kinds": kinds, "statuses": statuses})

FIELDS = ["kind","inventory_no","serial_no","name","manufacturer","model","status","department","location","responsible","ip_address","comment"]
LABELS = {"kind":"Тип","inventory_no":"Инвентарный номер","serial_no":"Серийный номер","name":"Наименование","manufacturer":"Производитель","model":"Модель","status":"Статус","department":"Подразделение","location":"Местоположение","responsible":"Ответственный","ip_address":"IP-адрес","comment":"Комментарий"}

@app.get("/assets/new", response_class=HTMLResponse)
def asset_new(request: Request, user: User = Depends(current_user)):
    can_edit(user); return templates.TemplateResponse("asset_form.html", {"request": request, "user": user, "asset": None})

@app.get("/assets/{asset_id}/edit", response_class=HTMLResponse)
def asset_edit(asset_id: int, request: Request, db: Session = Depends(db_session), user: User = Depends(current_user)):
    can_edit(user); obj = db.get(Asset, asset_id)
    if not obj: raise HTTPException(404)
    return templates.TemplateResponse("asset_form.html", {"request": request, "user": user, "asset": obj})

@app.post("/assets/save")
def asset_save(request: Request, asset_id: str = Form(""), kind: str = Form(), inventory_no: str = Form(), serial_no: str = Form(""), name: str = Form(), manufacturer: str = Form(""), model: str = Form(""), status: str = Form("В эксплуатации"), department: str = Form(""), location: str = Form(""), responsible: str = Form(""), ip_address: str = Form(""), comment: str = Form(""), db: Session = Depends(db_session), user: User = Depends(current_user)):
    verify_same_origin(request)
    can_edit(user)
    obj = db.get(Asset, int(asset_id)) if asset_id else Asset()
    if asset_id and not obj: raise HTTPException(404)
    values = locals()
    for f in FIELDS: setattr(obj, f, values[f].strip() or None)
    if not kind.strip() or not inventory_no.strip() or not name.strip(): raise HTTPException(422, "Тип, инвентарный номер и наименование обязательны")
    if not asset_id: db.add(obj)
    try:
        db.flush(); audit(db, user, "update" if asset_id else "create", "asset", obj.id, obj.inventory_no); db.commit()
    except Exception as e:
        db.rollback(); raise HTTPException(409, "Инвентарный, серийный номер или IP уже используется") from e
    return RedirectResponse("/assets", 303)

@app.post("/assets/{asset_id}/delete")
def asset_delete(asset_id: int, request: Request, db: Session = Depends(db_session), user: User = Depends(current_user)):
    verify_same_origin(request)
    can_edit(user); obj = db.get(Asset, asset_id)
    if not obj: raise HTTPException(404)
    inv = obj.inventory_no; db.delete(obj); audit(db, user, "delete", "asset", asset_id, inv); db.commit()
    return RedirectResponse("/assets", 303)

@app.get("/import", response_class=HTMLResponse)
def import_page(request: Request, user: User = Depends(current_user)):
    can_edit(user); return templates.TemplateResponse("import.html", {"request": request, "user": user})

def read_upload(content: bytes, filename: str):
    if filename.lower().endswith(".csv"):
        text = content.decode("utf-8-sig", errors="replace"); dialect = csv.Sniffer().sniff(text[:2048], delimiters=";,\t,")
        return list(csv.DictReader(io.StringIO(text), dialect=dialect))
    if filename.lower().endswith(".xlsx"):
        ws = load_workbook(io.BytesIO(content), read_only=True, data_only=True).active
        rows = ws.iter_rows(values_only=True); headers = [str(x or "").strip() for x in next(rows)]
        return [dict(zip(headers, row)) for row in rows]
    raise ValueError("Поддерживаются только CSV и XLSX")

@app.post("/import", response_class=HTMLResponse)
async def import_assets(request: Request, file: UploadFile = File(), db: Session = Depends(db_session), user: User = Depends(current_user)):
    verify_same_origin(request)
    can_edit(user)
    try:
        content = await file.read()
        if len(content) > int(os.getenv("MAX_UPLOAD_MB", "20")) * 1024 * 1024: raise ValueError("Файл слишком большой")
        raw = read_upload(content, file.filename or "")
        aliases = {**{k:k for k in FIELDS}, **{v.lower():k for k,v in LABELS.items()}}
        prepared, errors = [], []
        for num, row in enumerate(raw, 2):
            data = {aliases.get(str(k).strip().lower(), ""): str(v).strip() if v is not None else "" for k,v in row.items()}
            data = {k:v for k,v in data.items() if k}
            if not data.get("kind") or not data.get("inventory_no") or not data.get("name"): errors.append(f"Строка {num}: обязательны Тип, Инвентарный номер, Наименование")
            else: prepared.append(data)
        if errors: raise ValueError("; ".join(errors[:20]))
        created = updated = 0
        for data in prepared:
            obj = db.scalar(select(Asset).where(Asset.inventory_no == data["inventory_no"]))
            if obj: updated += 1
            else: obj = Asset(); db.add(obj); created += 1
            for f in FIELDS: setattr(obj, f, data.get(f) or ("В эксплуатации" if f == "status" else None))
        audit(db, user, "import", "asset", details=f"{file.filename}: создано {created}, обновлено {updated}"); db.commit()
        return templates.TemplateResponse("import.html", {"request": request, "user": user, "success": f"Импорт завершен: создано {created}, обновлено {updated}"})
    except Exception as e:
        db.rollback(); return templates.TemplateResponse("import.html", {"request": request, "user": user, "error": str(e)}, status_code=400)

@app.get("/export.xlsx")
def export(db: Session = Depends(db_session), user: User = Depends(current_user)):
    wb = Workbook(); ws = wb.active; ws.title = "Оборудование"; ws.append([LABELS[f] for f in FIELDS])
    for obj in db.scalars(select(Asset).order_by(Asset.kind, Asset.inventory_no)): ws.append([getattr(obj, f) for f in FIELDS])
    stream = io.BytesIO(); wb.save(stream); stream.seek(0)
    return StreamingResponse(stream, media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", headers={"Content-Disposition": 'attachment; filename="inventory.xlsx"'})

@app.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request, db: Session = Depends(db_session), user: User = Depends(current_user)):
    if user.role != "admin": raise HTTPException(403, "Admin access required")
    rows = db.scalars(select(Audit).order_by(Audit.created_at.desc()).limit(500)).all()
    return templates.TemplateResponse("audit.html", {"request": request, "user": user, "rows": rows})
