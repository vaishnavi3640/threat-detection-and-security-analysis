"""
Database engine, session factory and initialisation helpers.
"""
import os
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from database.models import Base

_THREATGUARD_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULT_DB = os.path.join(_THREATGUARD_DIR, "threatguard.db")

_DB_FILE = (os.environ.get("DATABASE_URL") or "").strip() or f"sqlite:///{_DEFAULT_DB}"
if "://" not in _DB_FILE:
    _DB_FILE = f"sqlite:///{_DB_FILE}"

_ENGINE_KWARGS = {"echo": False}
if _DB_FILE.startswith("sqlite"):
    _ENGINE_KWARGS["connect_args"] = {"check_same_thread": False}

engine = create_engine(_DB_FILE, **_ENGINE_KWARGS)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db() -> None:
    """Create all tables if they do not already exist."""
    Base.metadata.create_all(bind=engine)


def get_session() -> Session:
    """Return a new SQLAlchemy session. Caller is responsible for closing it."""
    return SessionLocal()


def get_db():
    """Context-manager style session (for use with 'with' statements)."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
