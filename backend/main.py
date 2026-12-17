from fastapi import FastAPI

app = FastAPI(
    title="Phishing URL Awareness Checker",
    description="Environment verification entry point for the Phishing URL Awareness Checker backend.",
    version="0.1.0",
)


@app.get("/api/health")
def health_check() -> dict[str, str]:
    """Return service health status for environment verification."""
    return {
        "status": "ok",
        "application": "Phishing URL Awareness Checker",
    }
