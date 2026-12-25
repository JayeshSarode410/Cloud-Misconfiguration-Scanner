"""Web API and dashboard. Start it with: python -m uvicorn api.main:app

There is no login, so only run it on your own computer (uvicorn's default).
"""

from pathlib import Path
from threading import Lock
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel
from starlette.middleware.trustedhost import TrustedHostMiddleware

from api.database import Database
from scanner.aws_client import ConnectionFailed, scan

ROOT = Path(__file__).resolve().parent.parent


class ScanRequest(BaseModel):
    mode: Literal["demo", "aws"]


def create_app(db_path: Path = ROOT / "data" / "scans.db") -> FastAPI:
    app = FastAPI(title="Cloud Misconfiguration Scanner")
    # Stops other websites from reaching this server through a DNS name they control.
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=["localhost", "127.0.0.1"])
    database = Database(db_path)
    # Demo mode redirects AWS calls for the whole process, so scans must never overlap.
    scan_lock = Lock()

    @app.post("/api/scans", status_code=201)
    def start_scan(request: ScanRequest) -> dict:
        if not scan_lock.acquire(blocking=False):
            raise HTTPException(409, "A scan is already running.")
        try:
            result = scan(request.mode)
        except ConnectionFailed as error:
            raise HTTPException(502, str(error)) from error
        finally:
            scan_lock.release()
        return database.get(database.save(result))

    @app.get("/api/scans")
    def list_scans() -> list[dict]:
        return database.history()

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: int) -> dict:
        saved = database.get(scan_id)
        if saved is None:
            raise HTTPException(404, "Scan not found.")
        return saved

    # Mounted last so it does not hide the API routes above.
    app.mount("/", StaticFiles(directory=ROOT / "frontend", html=True))
    return app


app = create_app()
