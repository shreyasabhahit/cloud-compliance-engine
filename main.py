"""
Root entry point for running Compliance Engine with Uvicorn.
Example:
    uvicorn main:app --port 9995 --reload
"""
from app.main import app

if __name__ == "__main__":
    import uvicorn
    from app.config import settings
    uvicorn.run("main:app", host=settings.HOST, port=settings.PORT, reload=settings.DEBUG)

