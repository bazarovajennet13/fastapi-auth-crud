from pydantic import BaseModel, Field
from typing import Optional

# ---------- 6.2: UserBase, User, UserInDB ----------
class UserBase(BaseModel):
    username: str

class UserCreate(UserBase):
    password: str
    role: Optional[str] = "user"          # для 7.1: роль по умолчанию 'user'

class UserInDB(UserBase):
    hashed_password: str
    role: str

# ---------- Для JWT ----------
class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"

class TokenData(BaseModel):
    username: str
    role: str

# ---------- 8.2: Todo ----------
class TodoCreate(BaseModel):
    title: str
    description: Optional[str] = None

class TodoUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    completed: Optional[bool] = None

class Todo(TodoCreate):
    id: int
    completed: bool = False