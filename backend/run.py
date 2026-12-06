import os
import sys

BACKEND_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_ROOT = os.path.dirname(BACKEND_DIR)
THREATGUARD_DIR = os.path.join(PROJECT_ROOT, "threatguard")

# Put backend first so backend/app.py takes precedence over threatguard/app.py
sys.path.insert(0, THREATGUARD_DIR)
sys.path.insert(0, BACKEND_DIR)

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(BACKEND_DIR, ".env"))
except ImportError:
    pass

if not os.environ.get("DATABASE_URL"):
    db_path = os.path.join(THREATGUARD_DIR, "threatguard.db")
    os.environ["DATABASE_URL"] = f"sqlite:///{db_path}"

from app import app

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    print(f"ThreatGuard API running on http://localhost:{port}")
    app.run(debug=debug, host=os.environ.get("HOST", "127.0.0.1"), port=port)
