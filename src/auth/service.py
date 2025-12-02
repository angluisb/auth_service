from fastapi import HTTPException, Depends
from sqlmodel.ext.asyncio.session import AsyncSession
from .schemas import UserCreateModel
from sqlmodel import select, or_, update
from .models import User, RefreshToken
from src.utils.main import generate_password_hash, verify_password, create_access_token, create_refresh_token, verify_access_token
from uuid import UUID
from jose import jwt, JWTError
from src.core.config import Config
from datetime import datetime, timezone
from sqlalchemy.orm import selectinload
from src.db.main import get_session
from fastapi.security import OAuth2PasswordBearer



oauth2_scheme = OAuth2PasswordBearer(tokenUrl="api/v1/auth/login")

class UserService:


    async def get_user_by_email(self, email:str, session: AsyncSession) -> User | None:
        statement = select(User).where(User.email == email)
        result = await session.exec(statement)
        user = result.first()
        return user
    
    async def get_user_by_username(self, username:str, session: AsyncSession) -> User | None:
        statement = select(User).where(User.username == username)
        result = await session.exec(statement)
        user = result.first()
        return user 
    
    async def get_user_by_uid(self,  uid:UUID, session: AsyncSession) -> User | None:
        statement = select(User).where(User.uid == uid)
        result = await session.exec(statement)
        user = result.first()
        return user 
    
    async def get_user_by_username_or_email(self,username_or_email:str, session: AsyncSession) -> User | None:
        statement = select(User).where(or_(
            User.email == username_or_email,
            User.username == username_or_email
        ))
        result = await session.exec(statement)
        user = result.first()
        return user


    async def user_exists(self, email:str, session: AsyncSession) -> bool:
        user = await self.get_user_by_email(email, session)
        return True if user is not None else False



    async def create_user(self, user_data:UserCreateModel, session: AsyncSession) -> User:
        #Validation
        if await self.user_exists(user_data.email, session):
            raise HTTPException(status_code=400, detail="Email already registered")
        
        existing_username = await self.get_user_by_username(user_data.username, session)
        if existing_username:
            raise HTTPException(status_code=400, detail="Username already registered")
        
        #Saving data
        user_data_dict = user_data.model_dump()
        new_user = User(
            **user_data_dict
        )
        new_user.password = generate_password_hash(user_data_dict['password'])

        session.add(new_user)
        await session.commit()
        await session.refresh(new_user)

        return new_user
    
    async def authenticate_user(self, email_or_username:str, password:str, session: AsyncSession) -> dict | None:
        user = await self.get_user_by_username_or_email(email_or_username, session)
        
        if not user or not verify_password(password, user.password):
            raise HTTPException(status_code=401, detail="Invalid Credentials")
        
        await self.revoke_all_user_tokens(str(user.uid), session)
        token = create_access_token(str(user.uid))
        refresh = await self.create_refresh_token(str(user.uid), session)
        
        await session.commit()

        return {
            "user": user,
            "access_token" : token,
            "token_type" : "bearer",
            "expires_in" : 900,
            "refresh_token" : refresh
        }
    
    async def create_refresh_token(self, user_uid:str, session:AsyncSession) -> str:
        token = create_refresh_token(user_uid)

        payload = jwt.decode(token, Config.JWT_SECRET, algorithms=[Config.JWT_ALGORITHM])
        jti = payload["jti"]
        exp = payload["exp"]
        expires_at = datetime.fromtimestamp(exp, tz=timezone.utc)

        new_token = RefreshToken(
            jti = jti,
            token = token,
            user_uid = user_uid,
            expires_at = expires_at,
            revoked = False
        )
        session.add(new_token)

        return token

    async def rotate_refresh_token(self, refresh_token_str: str, session: AsyncSession):
        """Valida, Revoca el viejo, y Emite uno nuevo."""
        
        try:
            payload = jwt.decode(refresh_token_str, Config.JWT_SECRET, algorithms=[Config.JWT_ALGORITHM])
            if payload.get("type") != "refresh":
                raise HTTPException(status_code=401, detail="Invalid type of token")
            jti = payload.get("jti")
        except JWTError:
            raise HTTPException(status_code=401, detail="Invalid Token or expired")

        #(Eager Loading)
        stmt = (
            select(RefreshToken)
            .where(RefreshToken.jti == jti)
            .options(selectinload(RefreshToken.user)) # <--- CLAVE 
        )
        result = await session.exec(stmt)
        stored_token = result.first()

        if not stored_token:
            raise HTTPException(status_code=401, detail="Token not found")

        
        if stored_token.revoked:
            # ALARMA: Token reutilizado -> Revocar todo al usuario
            await self.revoke_all_user_tokens(stored_token.user_uid, session)
            await session.commit()
            raise HTTPException(status_code=401, detail="Sign Out for security")

        stored_token.revoked = True
        session.add(stored_token)

        new_access_token = create_access_token(str(stored_token.user_uid))
        new_refresh_token = await self.create_refresh_token(str(stored_token.user_uid),session)
        try:
            await session.commit()
        except Exception as e:
            await session.rollback()
            raise HTTPException(status_code=500, detail="Error Saving tokens")

        return {
            "access_token": new_access_token,
            "refresh_token": new_refresh_token
        }
    
    async def revoke_all_user_tokens(self, user_uid:str,  session: AsyncSession):
        """Invalida todas las sesiones de un usuario"""
        stmt = (
            update(RefreshToken)
            .where(RefreshToken.user_uid == user_uid)
            .where(RefreshToken.revoked == False)
            .values(revoked = True)
        )
        await session.exec(stmt)

    async def change_password(self, user_uid:str, old_password:str, new_password:str, session: AsyncSession):
        user = await self.get_user_by_uid(user_uid,session)
        if not user or not verify_password(old_password, user.password):
            raise HTTPException(detail="Invalid Credentials", status_code=401)
        
        user.password = generate_password_hash(new_password)
        session.add(user)
        await session.commit()
        await session.refresh(user)

        await self.revoke_all_user_tokens(user_uid, session)
        await session.commit()

        return {
            "message": "Password updated Successfully"
        }
    
    async def get_current_user(self, token:str = Depends(oauth2_scheme), session: AsyncSession = Depends(get_session)):
        user_uid = verify_access_token(token,expected_type="access")
        if not user_uid:
            raise HTTPException(status_code=401, detail="Invalid Token")

        user = await self.get_user_by_uid(user_uid, session)
        if not user:
            raise HTTPException(status_code=401, detail="User not found")
        return user     


user_service = UserService()