from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import JSONResponse
from passlib.context import CryptContext
from pydantic import BaseModel
import secrets
import os
import jwt
from datetime import datetime, timedelta
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
import sqlite3
from typing import Optional, List

app = FastAPI()
security = HTTPBasic()

# Rate limiter
limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# PassLib для хеширования
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# In-memory база пользователей для заданий 6.1-6.5
fake_users_db = {}

# JWT настройки
SECRET_KEY = "secret-key-for-jwt"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

# RBAC роли
roles_db = {}

# ============ ЗАДАНИЕ 6.1 ============
@app.get("/login-basic")
def login_basic(credentials: HTTPBasicCredentials = Depends(security)):
    correct_username = secrets.compare_digest(credentials.username, "user")
    correct_password = secrets.compare_digest(credentials.password, "pass")

    if not (correct_username and correct_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return {"message": "You got my secret, welcome"}

# ============ ЗАДАНИЕ 6.2 ============
class UserBase(BaseModel):
    username: str

class User(UserBase):
    password: str

class UserInDB(UserBase):
    hashed_password: str

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password):
    return pwd_context.hash(password)

def auth_user(credentials: HTTPBasicCredentials = Depends(security)):
    username = credentials.username
    password = credentials.password

    user = fake_users_db.get(username)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

    if not verify_password(password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

    return user

@app.post("/register")
def register(user: User):
    if user.username in fake_users_db:
        raise HTTPException(status_code=409, detail="User already exists")

    hashed = get_password_hash(user.password)
    user_in_db = UserInDB(username=user.username, hashed_password=hashed)
    fake_users_db[user.username] = user_in_db

    return {"message": "User registered successfully"}

@app.get("/login")
def login(user: UserInDB = Depends(auth_user)):
    return {"message": f"Welcome, {user.username}!"}

# ============ ЗАДАНИЕ 6.3 ============
MODE = os.getenv("MODE", "DEV")
DOCS_USER = os.getenv("DOCS_USER", "admin")
DOCS_PASSWORD = os.getenv("DOCS_PASSWORD", "admin")

def verify_docs_credentials(credentials: HTTPBasicCredentials = Depends(security)):
    if MODE == "PROD":
        raise HTTPException(status_code=404, detail="Not found")

    correct_user = secrets.compare_digest(credentials.username, DOCS_USER)
    correct_pass = secrets.compare_digest(credentials.password, DOCS_PASSWORD)

    if not (correct_user and correct_pass):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return True

if MODE == "PROD":
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
else:
    @app.get("/docs", include_in_schema=False)
    async def custom_docs(credentials: HTTPBasicCredentials = Depends(verify_docs_credentials)):
        return get_swagger_ui_html(openapi_url="/openapi.json", title="docs")

# ============ ЗАДАНИЕ 6.4 ============
class Token(BaseModel):
    access_token: str
    token_type: str

class TokenData(BaseModel):
    username: Optional[str] = None

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=15)
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

@app.post("/token", response_model=Token)
async def login_for_access_token(username: str, password: str):
    user = fake_users_db.get(username)
    if not user or not verify_password(password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect username or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token = create_access_token(
        data={"sub": user.username}, expires_delta=access_token_expires
    )
    return {"access_token": access_token, "token_type": "bearer"}

def get_current_user(token: str):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        if username is None:
            raise credentials_exception
        token_data = TokenData(username=username)
    except jwt.PyJWTError:
        raise credentials_exception
    user = fake_users_db.get(token_data.username)
    if user is None:
        raise credentials_exception
    return user

@app.get("/protected_resource")
async def protected_resource(authorization: str = ""):
    if not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Invalid token")
    token = authorization[7:]
    user = get_current_user(token)
    return {"message": "Access granted", "user": user.username}

# ============ ЗАДАНИЕ 6.5 ============
@app.post("/register-rate")
@limiter.limit("1/minute")
async def register_with_rate_limit(request: Request, user: User):
    if user.username in fake_users_db:
        raise HTTPException(status_code=409, detail="User already exists")

    hashed = get_password_hash(user.password)
    user_in_db = UserInDB(username=user.username, hashed_password=hashed)
    fake_users_db[user.username] = user_in_db

    return {"message": "New user created"}

@app.post("/login-rate")
@limiter.limit("5/minute")
async def login_with_rate_limit(request: Request, user: User):
    db_user = fake_users_db.get(user.username)
    if not db_user:
        raise HTTPException(status_code=404, detail="User not found")

    if not verify_password(user.password, db_user.hashed_password):
        raise HTTPException(status_code=401, detail="Authorization failed")

    access_token = create_access_token(data={"sub": db_user.username})
    return {"access_token": access_token, "token_type": "bearer"}

# ============ ЗАДАНИЕ 7.1 ============
def require_role(required_roles: List[str]):
    def role_checker(token: str = ""):
        user = get_current_user(token)
        user_role = roles_db.get(user.username, "guest")
        if user_role not in required_roles:
            raise HTTPException(status_code=403, detail="Not enough permissions")
        return user
    return role_checker

@app.post("/assign-role")
async def assign_role(username: str, role: str):
    if role not in ["admin", "user", "guest"]:
        raise HTTPException(status_code=400, detail="Invalid role")
    roles_db[username] = role
    return {"message": f"Role {role} assigned to {username}"}

@app.get("/admin-only")
async def admin_only(authorization: str = ""):
    token = authorization[7:] if authorization.startswith("Bearer ") else ""
    checker = require_role(["admin"])
    checker(token)
    return {"message": "Admin access granted"}

@app.get("/user-resource")
async def user_resource(authorization: str = ""):
    token = authorization[7:] if authorization.startswith("Bearer ") else ""
    checker = require_role(["admin", "user"])
    checker(token)
    return {"message": "User access granted"}

@app.get("/guest-resource")
async def guest_resource(authorization: str = ""):
    token = authorization[7:] if authorization.startswith("Bearer ") else ""
    checker = require_role(["admin", "user", "guest"])
    checker(token)
    return {"message": "Guest access granted"}

# ============ ЗАДАНИЕ 8.1 ============
# Подключение к SQLite
def get_db_connection():
    conn = sqlite3.connect("users.db")
    conn.row_factory = sqlite3.Row
    return conn

# Создание таблицы (запустить один раз)
def init_db():
    conn = get_db_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()

@app.post("/register-db")
def register_db(user: User):
    conn = get_db_connection()
    try:
        conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            (user.username, user.password)
        )
        conn.commit()
        return {"message": "User registered successfully!"}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="User already exists")
    finally:
        conn.close()

# ============ ЗАДАНИЕ 8.2 ============
class TodoBase(BaseModel):
    title: str
    description: str

class Todo(TodoBase):
    id: int
    completed: bool = False

def get_todo_db_connection():
    conn = sqlite3.connect("todos.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_todo_db():
    conn = get_todo_db_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS todos (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            completed BOOLEAN DEFAULT 0
        )
    """)
    conn.commit()
    conn.close()

@app.post("/todos", response_model=Todo, status_code=201)
def create_todo(todo: TodoBase):
    conn = get_todo_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "INSERT INTO todos (title, description, completed) VALUES (?, ?, ?)",
        (todo.title, todo.description, False)
    )
    todo_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return {"id": todo_id, "title": todo.title, "description": todo.description, "completed": False}

@app.get("/todos/{todo_id}")
def get_todo(todo_id: int):
    conn = get_todo_db_connection()
    todo = conn.execute(
        "SELECT * FROM todos WHERE id = ?", (todo_id,)
    ).fetchone()
    conn.close()

    if todo is None:
        raise HTTPException(status_code=404, detail="Todo not found")

    return dict(todo)

@app.put("/todos/{todo_id}")
def update_todo(todo_id: int, todo: Todo):
    conn = get_todo_db_connection()
    existing = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    if existing is None:
        conn.close()
        raise HTTPException(status_code=404, detail="Todo not found")

    conn.execute(
        "UPDATE todos SET title = ?, description = ?, completed = ? WHERE id = ?",
        (todo.title, todo.description, todo.completed, todo_id)
    )
    conn.commit()
    conn.close()

    return {"id": todo_id, "title": todo.title, "description": todo.description, "completed": todo.completed}

@app.delete("/todos/{todo_id}")
def delete_todo(todo_id: int):
    conn = get_todo_db_connection()
    existing = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
    if existing is None:
        conn.close()
        raise HTTPException(status_code=404, detail="Todo not found")

    conn.execute("DELETE FROM todos WHERE id = ?", (todo_id,))
    conn.commit()
    conn.close()

    return {"message": "Todo deleted successfully"}

if __name__ == "__main__":
    import uvicorn
    init_db()
    init_todo_db()
    uvicorn.run(app, host="0.0.0.0", port=8000)
