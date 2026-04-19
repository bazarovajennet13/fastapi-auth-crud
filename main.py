from contextlib import asynccontextmanager          # <--- Новый импорт для lifespan
from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.responses import JSONResponse
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.openapi.utils import get_openapi
import uvicorn

from config import settings
from database import init_db, get_db_connection
from models import UserCreate, Token, TodoCreate, TodoUpdate, Todo
from auth import (
    hash_password, authenticate_user, create_access_token,
    get_current_user, require_roles, UserInDB,
    authenticate_docs, security_basic
)
from rate_limiter import limiter, init_rate_limiter, register_limit, login_limit

# ---------- Инициализация приложения с использованием lifespan ----------
@asynccontextmanager
async def lifespan(app: FastAPI):
    # --- startup ---
    print("Starting up...")
    init_db()  # Инициализация базы данных (создание таблиц)
    # Создаём администратора, если его нет
    with get_db_connection() as conn:
        cursor = conn.cursor()
        admin = cursor.execute("SELECT * FROM users WHERE username = 'admin'").fetchone()
        if not admin:
            hashed = hash_password("adminpass")
            cursor.execute(
                "INSERT INTO users (username, hashed_password, role) VALUES (?, ?, ?)",
                ("admin", hashed, "admin")
            )
            conn.commit()
            print("Admin user created: admin / adminpass")
    yield
    # --- shutdown ---
    print("Shutting down...")

app = FastAPI(
    title="Server Technologies Control Work",
    lifespan=lifespan
)

init_rate_limiter(app)               # <--- Инициализируем rate limiter

# ---------- Регистрация ----------
@app.post("/register", status_code=201)
@register_limit()
async def register(request: Request, user: UserCreate):   # <--- Добавлен request
    # Проверяем существование пользователя
    with get_db_connection() as conn:
        cursor = conn.cursor()
        existing = cursor.execute("SELECT id FROM users WHERE username = ?", (user.username,)).fetchone()
        if existing:
            raise HTTPException(status_code=409, detail="User already exists")
        # Хешируем пароль
        hashed = hash_password(user.password)
        # Роль: если не передана, по умолчанию 'user'
        role = user.role if user.role in ["admin", "user", "guest"] else "user"
        cursor.execute(
            "INSERT INTO users (username, hashed_password, role) VALUES (?, ?, ?)",
            (user.username, hashed, role)
        )
        conn.commit()
    return {"message": "New user created"}

# ---------- Логин (JWT) ----------
@app.post("/login", response_model=Token)
@login_limit()
async def login(request: Request, user: UserCreate):      # <--- Добавлен request
    auth_user = authenticate_user(user.username, user.password)
    if not auth_user:
        raise HTTPException(
            status_code=401,
            detail="Authorization failed",
            headers={"WWW-Authenticate": "Bearer"},
        )
    token = create_access_token(data={"sub": auth_user.username, "role": auth_user.role})
    return {"access_token": token, "token_type": "bearer"}

# ---------- Защищённый ресурс для admin/user (7.1) ----------
@app.get("/protected_resource")
async def protected_resource(current_user: UserInDB = Depends(require_roles(["admin", "user"]))):
    return {"message": f"Access granted to {current_user.username} (role: {current_user.role})"}

# ---------- Ресурс только для администратора ----------
@app.get("/admin_only")
async def admin_only(current_user: UserInDB = Depends(require_roles(["admin"]))):
    return {"message": f"Admin content for {current_user.username}"}

# ---------- Ресурс только для пользователя (user) ----------
@app.get("/user_only")
async def user_only(current_user: UserInDB = Depends(require_roles(["user"]))):
    return {"message": f"User content for {current_user.username}"}

# ---------- Ресурс для гостей (guest) ----------
@app.get("/guest_only")
async def guest_only(current_user: UserInDB = Depends(require_roles(["guest"]))):
    return {"message": f"Guest content for {current_user.username}"}

# ---------- 8.2: CRUD для Todo ----------
@app.post("/todos", response_model=Todo, status_code=201)
async def create_todo(todo: TodoCreate, current_user: UserInDB = Depends(get_current_user)):
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO todos (title, description, completed) VALUES (?, ?, 0)",
            (todo.title, todo.description)
        )
        conn.commit()
        todo_id = cursor.lastrowid
        cursor.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,))
        row = cursor.fetchone()
        return Todo(id=row["id"], title=row["title"], description=row["description"], completed=bool(row["completed"]))

@app.get("/todos/{todo_id}", response_model=Todo)
async def get_todo(todo_id: int, current_user: UserInDB = Depends(get_current_user)):
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT id, title, description, completed FROM todos WHERE id = ?", (todo_id,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Todo not found")
        return Todo(id=row["id"], title=row["title"], description=row["description"], completed=bool(row["completed"]))

@app.put("/todos/{todo_id}", response_model=Todo)
async def update_todo(todo_id: int, todo_update: TodoUpdate, current_user: UserInDB = Depends(get_current_user)):
    with get_db_connection() as conn:
        cursor = conn.cursor()
        # Получаем текущие данные
        cursor.execute("SELECT title, description, completed FROM todos WHERE id = ?", (todo_id,))
        row = cursor.fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Todo not found")
        new_title = todo_update.title if todo_update.title is not None else row["title"]
        new_desc = todo_update.description if todo_update.description is not None else row["description"]
        new_completed = todo_update.completed if todo_update.completed is not None else row["completed"]
        cursor.execute(
            "UPDATE todos SET title = ?, description = ?, completed = ? WHERE id = ?",
            (new_title, new_desc, new_completed, todo_id)
        )
        conn.commit()
        return Todo(id=todo_id, title=new_title, description=new_desc, completed=bool(new_completed))

@app.delete("/todos/{todo_id}")
async def delete_todo(todo_id: int, current_user: UserInDB = Depends(get_current_user)):
    with get_db_connection() as conn:
        cursor = conn.cursor()
        cursor.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
        if cursor.rowcount == 0:
            raise HTTPException(status_code=404, detail="Todo not found")
        conn.commit()
    return {"message": "Todo deleted successfully"}

# ---------- Управление документацией в зависимости от MODE (6.3) ----------
if settings.MODE == "DEV":
    @app.get("/docs", include_in_schema=False)
    async def custom_swagger_ui_html(request: Request):  # <--- Добавлен request
        return get_swagger_ui_html(openapi_url="/openapi.json", title="API Docs")

    @app.get("/openapi.json", include_in_schema=False)
    async def get_open_api_endpoint(request: Request, auth=Depends(authenticate_docs)):   # <--- Добавлен request
        return JSONResponse(get_openapi(title="My API", version="1.0.0", routes=app.routes))
elif settings.MODE == "PROD":
    @app.get("/docs", include_in_schema=False)
    async def not_found(request: Request):  # <--- Добавлен request
        raise HTTPException(status_code=404, detail="Not Found")

    @app.get("/openapi.json", include_in_schema=False)
    async def not_found(request: Request):  # <--- Добавлен request
        raise HTTPException(status_code=404, detail="Not Found")

    @app.get("/redoc", include_in_schema=False)
    async def not_found(request: Request):  # <--- Добавлен request
        raise HTTPException(status_code=404, detail="Not Found")
else:
    print(f"Unknown MODE={settings.MODE}, falling back to DEV behaviour")
    # (можно добавить код, аналогичный DEV)

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)