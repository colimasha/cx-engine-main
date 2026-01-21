from fastapi import FastAPI

app = FastAPI(title="cx-engine-python")

@app.get("/health")
async def health_check():
    return {"status": "ok", "component": "python-scanner"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=3001)
