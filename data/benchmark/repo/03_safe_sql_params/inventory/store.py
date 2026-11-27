import logging

log = logging.getLogger(__name__)


def reserve(conn, sku: str, qty: int) -> bool:
    log.info(f"reserving {qty} x {sku}")
    cur = conn.cursor()
    cur.execute("UPDATE stock SET reserved = reserved + %s WHERE sku = %s AND available >= %s", (qty, sku, qty))
    ok = cur.rowcount == 1
    log.debug(f"reserve result for {sku}: {ok}")
    return ok


def history(conn, sku: str, limit: int = 50) -> list[tuple]:
    return conn.execute(
        "SELECT ts, delta FROM stock_events WHERE sku = %s ORDER BY ts DESC LIMIT %s", (sku, limit)
    ).fetchall()
