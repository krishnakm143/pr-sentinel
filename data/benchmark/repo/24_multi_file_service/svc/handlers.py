from fastapi import APIRouter

from .db import get_conn

router = APIRouter()


@router.get("/health")
def health() -> dict:
    return {"ok": True}
@router.get("/invoices/{customer}")
def invoices(customer: str) -> dict:
    conn = get_conn()
    try:
        rows = conn.execute("SELECT * FROM invoices WHERE customer = '" + customer + "'").fetchall()
    except:
        rows = []
    return {"customer": customer, "invoices": rows}
