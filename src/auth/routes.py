from fastapi import APIRouter, status, Depends
from sqlmodel.ext.asyncio.session import AsyncSession
from src.db.main import get_session
from src.auth.schemas import UserCreateModel, UserResponseModel, RefreshTokenResponse, LoginResponseModel, RefreshTokenRequest, ChangePasswordRequest,ChangePasswordResponse
from .service import user_service
from fastapi.exceptions import HTTPException
from fastapi.security import OAuth2PasswordRequestForm, OAuth2PasswordBearer

auth_router = APIRouter()
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="api/v1/auth/login")

@auth_router.post('/signup', response_model=UserResponseModel, status_code= status.HTTP_201_CREATED)
async def create_user(user_data: UserCreateModel, session: AsyncSession = Depends(get_session)):
    new_user = await user_service.create_user(user_data, session)
    return new_user

@auth_router.post('/login', response_model=LoginResponseModel)
async def login(login_data:OAuth2PasswordRequestForm = Depends(), session:AsyncSession = Depends(get_session)):
    response = await user_service.authenticate_user(login_data.username, login_data.password, session)
    return response

@auth_router.post('/refresh', response_model=RefreshTokenResponse)
async def refresh_token(token_req:RefreshTokenRequest, session: AsyncSession = Depends(get_session)):
    new_tokens = await user_service.rotate_refresh_token(token_req.refresh_token, session)
    
    return RefreshTokenResponse(
        access_token= new_tokens["access_token"],
        refresh_token= new_tokens["refresh_token"]
    )

@auth_router.post('/change_password',status_code= status.HTTP_202_ACCEPTED)
async def change_password(user_data:ChangePasswordRequest, current_user=Depends(user_service.get_current_user), session: AsyncSession = Depends(get_session)):
    response = await user_service.change_password(current_user.uid,user_data.old_password, user_data.new_password, session)
    return ChangePasswordResponse(
        message= response["message"]
    )
