from jose import JWTError, jwt
from passlib.context import CryptContext
from datetime import datetime, timedelta, timezone
from src.core.config import Config
import uuid

password_context = CryptContext(
    schemes = ['bcrypt']
)
REFRESH_TOKEN_EXPIRE_DAYS = 7

def generate_password_hash(password: str) -> str:
    hash = password_context.hash(password)
    return hash

def verify_password(password:str, hash:str)-> bool:
    return password_context.verify(password,hash)

#cambio de code : type en to_encode
def create_access_token(user_uid:str) -> str:
    expire  = datetime.now(timezone.utc) + timedelta(minutes=10)
    to_encode = {
        "sub" : str(user_uid),
        "exp" : expire,
        "type": "access"
    }
    encoded_jwt = jwt.encode(
        to_encode,
        Config.JWT_SECRET,
        algorithm= Config.JWT_ALGORITHM
    )
    return encoded_jwt

#Cambio de code : parametro expected_type
def verify_access_token(token:str, expected_type:str) -> str | None:
    try:
        payload = jwt.decode(
            token,
            Config.JWT_SECRET,
            algorithms = [Config.JWT_ALGORITHM]
        )
        user_uid : str = payload.get('sub')

        #cambio de code
        token_type : str = payload.get('type')
        ####
        if user_uid is None:
            return None
        #Cambio de code
        if token_type != expected_type:
            return None
        #######
        return user_uid
    except JWTError:
        return None
    

def create_refresh_token(user_uid:str) -> str | None:
    token_id = str(uuid.uuid4())
    expire = datetime.now(timezone.utc) + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    to_encode = {
        "sub" : str(user_uid),
        "exp" : expire,
        "type": "refresh",
        "jti" : token_id
    }
    encoded_refresh_jwt = jwt.encode(
        to_encode,
        Config.JWT_SECRET,
        algorithm=Config.JWT_ALGORITHM
    )
    return encoded_refresh_jwt

