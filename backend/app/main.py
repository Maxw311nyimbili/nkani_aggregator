from fastapi import FastAPI

from .routers import health

app = FastAPI(title="Nkani API")

app.include_router(health.router)
