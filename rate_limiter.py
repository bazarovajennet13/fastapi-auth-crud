from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from fastapi import FastAPI, Request

# Инициализируем лимитер с именем "limiter"
limiter = Limiter(key_func=get_remote_address, default_limits=[])

def init_rate_limiter(app: FastAPI):
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

# Декораторы с разными лимитами
def register_limit():
    return limiter.limit("1/minute")

def login_limit():
    return limiter.limit("5/minute")