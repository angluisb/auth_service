from sqlmodel import SQLModel
from sqlalchemy.ext.asyncio import create_async_engine
from src.core.config import Config
from sqlmodel.ext.asyncio.session import AsyncSession
from sqlalchemy.orm import sessionmaker

engine = create_async_engine (
        url = Config.DATABASE_URL,
        pool_pre_ping= True,
        echo= True,
    )

async_session_maker = sessionmaker(
        bind=engine,
        class_= AsyncSession,
        expire_on_commit= False
    )


async def init_db():
    from src.auth.models import User
    async with engine.begin() as conn:
        await conn.run_sync(SQLModel.metadata.create_all)


async def get_session() -> AsyncSession:
    async with async_session_maker() as session:
        yield session