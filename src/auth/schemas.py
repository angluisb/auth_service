from pydantic import BaseModel, Field
import uuid
from datetime import datetime

class UserModel(BaseModel):
    uid : uuid.UUID
    username : str
    email : str
    is_verified : bool
    password : str
    created_at : datetime
    updated_at : datetime

class UserCreateModel(BaseModel):
    username : str = Field (max_length=54)
    email : str = Field(max_length=30)
    password : str = Field(min_length=8, max_length=63)

class UserResponseModel(BaseModel):
    uid : uuid.UUID
    username : str
    email : str
    is_verified : bool
    created_at : datetime
    updated_at : datetime

class UserLoginModel(BaseModel):
    email : str = Field(max_length=30)
    password : str = Field(min_length=8, max_length=63)

class LoginResponseModel(BaseModel):
    user : UserResponseModel
    token_type : str
    access_token : str
    expires_in : int
    refresh_token : str

class RefreshTokenResponse(BaseModel):
    refresh_token : str
    access_token : str

class RefreshTokenRequest(BaseModel):
    refresh_token : str

class ChangePasswordRequest(BaseModel):
    user_uid : uuid.UUID
    old_password : str
    new_password : str

class ChangePasswordResponse(BaseModel):
    message : str
