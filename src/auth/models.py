import uuid
from sqlalchemy.orm import declarative_base, relationship
from datetime import datetime
import sqlalchemy.dialects.postgresql as pg
from sqlalchemy import func, Column, String, Boolean, ForeignKey

Base = declarative_base()

class User(Base):
    __tablename__ = "users"
    uid = Column(
            pg.UUID(as_uuid=True),
            primary_key= True,
            default=uuid.uuid4,
            nullable= False,   
        )
    username = Column(String, unique=True, nullable= False, index=True)
    email = Column(String, unique=True, nullable= False, index=True)
    is_verified = Column(Boolean, default = False, nullable= False)
    password = Column(String, nullable= False)

    created_at = Column(
            pg.TIMESTAMP(timezone=True),
            server_default= func.now(),
            nullable= False
        )
    updated_at = Column(
            pg.TIMESTAMP(timezone=True),
            server_default= func.now(),
            onupdate= func.now(),
            nullable= False
        )
    refresh_tokens = relationship(
        "RefreshToken",
        back_populates= "user",
        cascade= "all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"User: {self.username} has been created"
    

class RefreshToken(Base):
    __tablename__ = "refresh_tokens"

    uid = Column(
        pg.UUID(as_uuid= True),
        primary_key= True,
        default= uuid.uuid4,
        nullable= False
    )

    jti = Column(String, index=True, nullable= False)
    token = Column(String, index=True, nullable= False)
    revoked = Column(Boolean, default=False, nullable=False)

    created_at = Column(
        pg.TIMESTAMP(timezone=True),
        server_default=func.now(),
        nullable=False
    )
    expires_at = Column(
        pg.TIMESTAMP(timezone=True),
        nullable=False
    )
    user_uid = Column(
        pg.UUID(as_uuid=True),
        ForeignKey("users.uid", ondelete="CASCADE"),
        nullable=False
    )

    user = relationship("User", back_populates="refresh_tokens")

    def __repr__(self) -> str:
        return f"<RefreshToken: {self.jti} by user {self.user_uid} >"
    


