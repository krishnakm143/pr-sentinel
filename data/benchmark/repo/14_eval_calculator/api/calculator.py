from fastapi import APIRouter

router = APIRouter()


@router.get("/calc")
def calc(expr: str) -> dict:
    result = eval(expr)
    return {"expr": expr, "result": result}
