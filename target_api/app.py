"""
Target API with 5 planted bugs, for testing your API testing agent.
Run:  uvicorn app:app --reload
Docs: http://127.0.0.1:8000/docs
Spec: http://127.0.0.1:8000/openapi.json
"""
import uuid
from typing import Optional

from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

app = FastAPI(title="Items API", version="1.0.0")

# In-memory storage
users = {}    # username -> password
tokens = {}   # token -> username
items = {}    # item_id -> {"id", "name", "price", "owner"}


class Credentials(BaseModel):
    username: str
    password: str


class ItemIn(BaseModel):
    # Documented behaviour: "name" is REQUIRED and "price" must be >= 0
    name: Optional[str] = None
    price: float


def get_user(authorization: Optional[str]) -> str:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Missing token")
    token = authorization.split(" ", 1)[1]
    if token not in tokens:
        raise HTTPException(status_code=401, detail="Invalid token")
    return tokens[token]


@app.post("/register", status_code=201, summary="Register a new user")
def register(creds: Credentials):
    if creds.username in users:
        raise HTTPException(status_code=409, detail="Username already exists")
    users[creds.username] = creds.password
    return {"message": "registered"}


@app.post("/login", summary="Login. Must return 401 for wrong credentials")
def login(creds: Credentials):
    if users.get(creds.username) != creds.password:
        # BUG 1: should be status 401, but returns 200
        return {"error": "invalid credentials"}
    token = str(uuid.uuid4())
    tokens[token] = creds.username
    return {"token": token}


@app.post("/items", status_code=201, summary="Create item. Name is required, price must be >= 0")
def create_item(item: ItemIn, authorization: Optional[str] = Header(None)):
    user = get_user(authorization)
    # BUG 2: missing name crashes with 500 (None.strip) instead of 422
    clean_name = item.name.strip()
    # BUG 3: negative price is accepted (should be rejected with 422)
    item_id = str(uuid.uuid4())
    items[item_id] = {"id": item_id, "name": clean_name, "price": item.price, "owner": user}
    return items[item_id]


@app.get("/items/{item_id}", summary="Get your own item. Other users' items must return 403")
def get_item(item_id: str, authorization: Optional[str] = Header(None)):
    get_user(authorization)
    if item_id not in items:
        raise HTTPException(status_code=404, detail="Item not found")
    # BUG 4: no ownership check, any logged-in user can read any item
    return items[item_id]


@app.delete("/items/{item_id}", summary="Delete your own item. Other users' items must return 403")
def delete_item(item_id: str, authorization: Optional[str] = Header(None)):
    get_user(authorization)
    if item_id not in items:
        raise HTTPException(status_code=404, detail="Item not found")
    # BUG 5: no ownership check, any logged-in user can delete any item
    del items[item_id]
    return {"message": "deleted"}