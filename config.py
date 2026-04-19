import os
from dotenv import load_dotenv

load_dotenv()

class Settings:
    MODE: str = os.getenv("MODE", "DEV")
    SECRET_KEY: str = os.getenv("SECRET_KEY", "default-dev-key-change-me")
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 30

    DOCS_USER: str = os.getenv("DOCS_USER", "docsuser")
    DOCS_PASSWORD: str = os.getenv("DOCS_PASSWORD", "docspass")

    DATABASE_URL: str = "sqlite:///./app.db"  # для SQLite

settings = Settings()