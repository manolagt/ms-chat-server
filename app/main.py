import os
from datetime import datetime, timedelta, timezone
from typing import Generator

import jwt
from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pwdlib import PasswordHash
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, String, Text, DateTime, ForeignKey, select, or_
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker, Session

APP_ENV = os.getenv("APP_ENV", "development")
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./mschat.db")
JWT_SECRET = os.getenv("JWT_SECRET")
if not JWT_SECRET or len(JWT_SECRET) < 32:
    if APP_ENV == "production":
        raise RuntimeError("Set a strong JWT_SECRET (at least 32 characters) in the host environment.")
    JWT_SECRET = "dev-only-change-this-secret-before-deployment-123456"

JWT_ALGORITHM = "HS256"
TOKEN_MINUTES = int(os.getenv("TOKEN_MINUTES", "10080"))
ALLOWED_ORIGINS = [x.strip() for x in os.getenv("ALLOWED_ORIGINS", "http://localhost:8000").split(",") if x.strip()]

connect_args = {"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(DATABASE_URL, connect_args=connect_args, pool_pre_ping=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)

class Base(DeclarativeBase):
    pass

class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

class Message(Base):
    __tablename__ = "messages"
    id: Mapped[int] = mapped_column(primary_key=True)
    sender_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    recipient_id: Mapped[int] = mapped_column(ForeignKey("users.id"), index=True)
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True)

password_hash = PasswordHash.recommended()
bearer = HTTPBearer(auto_error=False)

class RegisterIn(BaseModel):
    username: str = Field(min_length=3, max_length=24, pattern=r"^[A-Za-z0-9_]+$")
    password: str = Field(min_length=10, max_length=128)

class LoginIn(BaseModel):
    username: str = Field(min_length=3, max_length=24)
    password: str = Field(min_length=1, max_length=128)

class MessageIn(BaseModel):
    recipient_username: str = Field(min_length=3, max_length=24)
    body: str = Field(min_length=1, max_length=4000)

def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

def make_token(user_id: int) -> str:
    now = datetime.now(timezone.utc)
    payload = {"sub": str(user_id), "iat": now, "exp": now + timedelta(minutes=TOKEN_MINUTES)}
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None:
        raise HTTPException(status_code=401, detail="Not authenticated")
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = int(payload["sub"])
    except (jwt.InvalidTokenError, KeyError, ValueError):
        raise HTTPException(status_code=401, detail="Invalid or expired token")
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=401, detail="Account not found")
    return user

app = FastAPI(title="M.S Chat API", version="0.1.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type"],
)

@app.on_event("startup")
def startup() -> None:
    Base.metadata.create_all(bind=engine)

@app.get("/health")
def health():
    return {"status": "ok", "service": "ms-chat-api"}

@app.post("/auth/register", status_code=201)
def register(data: RegisterIn, db: Session = Depends(get_db)):
    username = data.username.strip()
    exists = db.scalar(select(User).where(User.username.ilike(username)))
    if exists:
        raise HTTPException(status_code=409, detail="Username is already taken")
    user = User(username=username, password_hash=password_hash.hash(data.password))
    db.add(user)
    db.commit()
    db.refresh(user)
    return {"access_token": make_token(user.id), "token_type": "bearer", "username": user.username}

@app.post("/auth/login")
def login(data: LoginIn, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.username.ilike(data.username.strip())))
    if user is None or not password_hash.verify(data.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Incorrect username or password")
    return {"access_token": make_token(user.id), "token_type": "bearer", "username": user.username}

@app.get("/users/me")
def me(user: User = Depends(current_user)):
    return {"id": user.id, "username": user.username}

@app.get("/users/{username}")
def find_user(username: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    found = db.scalar(select(User).where(User.username.ilike(username)))
    if found is None:
        raise HTTPException(status_code=404, detail="User not found")
    return {"id": found.id, "username": found.username}

@app.post("/messages", status_code=201)
def send_message(data: MessageIn, sender: User = Depends(current_user), db: Session = Depends(get_db)):
    recipient = db.scalar(select(User).where(User.username.ilike(data.recipient_username.strip())))
    if recipient is None:
        raise HTTPException(status_code=404, detail="Recipient not found")
    if recipient.id == sender.id:
        raise HTTPException(status_code=400, detail="You cannot message yourself")
    message = Message(sender_id=sender.id, recipient_id=recipient.id, body=data.body)
    db.add(message)
    db.commit()
    db.refresh(message)
    return {
        "id": message.id,
        "sender": sender.username,
        "recipient": recipient.username,
        "body": message.body,
        "created_at": message.created_at.isoformat(),
    }

@app.get("/messages/{username}")
def conversation(username: str, before_id: int | None = None, limit: int = 50,
                 user: User = Depends(current_user), db: Session = Depends(get_db)):
    peer = db.scalar(select(User).where(User.username.ilike(username)))
    if peer is None:
        raise HTTPException(status_code=404, detail="User not found")
    if peer.id == user.id:
        raise HTTPException(status_code=400, detail="Invalid conversation")
    stmt = select(Message).where(
        or_(
            (Message.sender_id == user.id) & (Message.recipient_id == peer.id),
            (Message.sender_id == peer.id) & (Message.recipient_id == user.id),
        )
    )
    if before_id is not None:
        stmt = stmt.where(Message.id < before_id)
    rows = db.scalars(stmt.order_by(Message.id.desc()).limit(max(1, min(limit, 100)))).all()
    rows.reverse()
    return [{
        "id": m.id,
        "sender": user.username if m.sender_id == user.id else peer.username,
        "recipient": peer.username if m.sender_id == user.id else user.username,
        "body": m.body,
        "created_at": m.created_at.isoformat(),
    } for m in rows]