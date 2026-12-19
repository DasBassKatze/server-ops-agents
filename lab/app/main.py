from pathlib import Path
from typing import Annotated, Literal

import psycopg
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.templating import Jinja2Templates
from psycopg import sql
from psycopg.rows import dict_row
from starlette.responses import HTMLResponse, JSONResponse

app = FastAPI(title="Программа лояльности")
templates = Jinja2Templates(directory=str(Path(__file__).resolve().parent))
Page = Annotated[int, Query(ge=1, le=2_147_483_647)]
PageSize = Annotated[int, Query(ge=1, le=100)]


def connect():
    return psycopg.connect(
        host="/run/postgresql", dbname="loyalty", user="loyalty_app",
        row_factory=dict_row, connect_timeout=3, options="-c statement_timeout=3000",
    )


@app.exception_handler(psycopg.OperationalError)
async def unavailable(request: Request, exc: psycopg.OperationalError):
    return JSONResponse({"detail": "База данных недоступна"}, status_code=503)


def list_page(db, table: Literal["users", "orders"], page: int, page_size: int):
    name = sql.Identifier(table)
    total = db.execute(sql.SQL("SELECT count(*) AS n FROM {}").format(name)).fetchone()["n"]
    items = db.execute(
        sql.SQL("SELECT * FROM {} ORDER BY id LIMIT %s OFFSET %s").format(name),
        (page_size, (page - 1) * page_size),
    ).fetchall()
    return {"items": items, "total": total, "page": page, "page_size": page_size,
            "pages": (total + page_size - 1) // page_size}


@app.get("/health")
def health():
    with connect() as db:
        db.execute("SELECT 1 FROM users, orders, bonus_transactions LIMIT 0")
    return {"status": "ok"}


@app.get("/users")
def users(page: Page = 1, page_size: PageSize = 20):
    with connect() as db:
        return list_page(db, "users", page, page_size)


@app.get("/users/{id}")
def user(id: int):
    with connect() as db:
        row = db.execute("SELECT * FROM users WHERE id = %s", (id,)).fetchone()
    if row is None:
        raise HTTPException(404, "Пользователь не найден")
    return row


@app.get("/orders")
def orders(page: Page = 1, page_size: PageSize = 20):
    with connect() as db:
        return list_page(db, "orders", page, page_size)


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request, page: Page = 1, page_size: PageSize = 20):
    with connect() as db:
        data = list_page(db, "users", page, page_size)
        stats = db.execute("""
            SELECT count(*) FILTER (WHERE is_active) AS active,
                   coalesce(sum(bonus_balance), 0) AS balance,
                   (SELECT count(*) FROM orders) AS orders
            FROM users
        """).fetchone()
    return templates.TemplateResponse(request, "index.html", {**data, "stats": stats})
