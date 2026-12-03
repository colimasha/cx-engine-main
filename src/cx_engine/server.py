"""HTTP API. Install with `pip install "cx-engine[server]"` and run `cx serve`."""
import hmac
import os
import re
import tempfile

from . import __version__
from .engine import Engine

HEX = re.compile(r"^[0-9a-fA-F]{32,64}$")


def create_app(engine: Engine | None = None):
    from fastapi import BackgroundTasks, Depends, FastAPI, File, Header, HTTPException, UploadFile
    from pydantic import BaseModel, Field

    eng = engine or Engine()
    key = os.environ.get("CX_API_KEY")
    app = FastAPI(title="CX Engine", version=__version__)

    class HashBatch(BaseModel):
        hashes: list[str] = Field(max_length=1000)

    def auth(x_api_key: str | None = Header(default=None)):
        if key and not (x_api_key and hmac.compare_digest(x_api_key, key)):
            raise HTTPException(401, "invalid api key")

    @app.get("/healthz")
    def health():
        return {"status": "ok", "version": __version__, "counts": eng.db.counts(), "updating": eng.updating}

    @app.get("/v1/hash/{h}", dependencies=[Depends(auth)])
    def lookup(h: str):
        if not HEX.match(h) or len(h) not in (32, 40, 64):
            raise HTTPException(400, "expected a hex md5, sha1 or sha256")
        return eng.scan_hash(h).to_dict()

    @app.post("/v1/hashes/check", dependencies=[Depends(auth)])
    def batch(body: HashBatch):
        out = {}
        for h in body.hashes:
            if HEX.match(h) and len(h) in (32, 40, 64):
                out[h.lower()] = eng.scan_hash(h).to_dict()
        return out

    @app.post("/v1/scan", dependencies=[Depends(auth)])
    def scan(file: UploadFile = File(...)):
        path, total = None, 0
        try:
            with tempfile.NamedTemporaryFile(delete=False, dir=eng.cfg.tmp_dir, suffix=".apk") as tmp:
                path = tmp.name
                while chunk := file.file.read(1 << 20):
                    total += len(chunk)
                    if total > eng.cfg.max_upload_bytes:
                        raise HTTPException(413, "file too large")
                    tmp.write(chunk)
            return eng.scan_path(path).to_dict()
        finally:
            if path and os.path.exists(path):
                os.unlink(path)

    @app.post("/v1/update", status_code=202, dependencies=[Depends(auth)])
    def update(tasks: BackgroundTasks):
        if eng.updating:
            return {"status": "already-running"}
        tasks.add_task(eng.update)
        return {"status": "started"}

    return app
