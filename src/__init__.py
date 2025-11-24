from fastapi import FastAPI
from contextlib import asynccontextmanager
from src.db.main import init_db, engine
from src.auth.routes import auth_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    print(f"Server is Starting...")
    await init_db()
    yield
    print(f"Server has been stopped")
    await engine.dispose()

version = "v1"

app = FastAPI(
    title= "Auth Service",
    description="A REST API for an auth service",
    version= version,
    lifespan= lifespan
)

app.include_router(auth_router, prefix=f"/api/{version}/auth", tags=['auth'])

