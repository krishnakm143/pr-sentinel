from datetime import date

from .connection import get_cursor


def revenue_by_day(start: date, end: date) -> list[tuple]:
    with get_cursor() as cur:
        cur.execute(
            "SELECT day, SUM(amount) FROM payments WHERE day BETWEEN %s AND %s GROUP BY day",
            (start, end),
        )
        return cur.fetchall()
def top_customers(region: str, n: int) -> list[tuple]:
    sql = "SELECT customer_id, SUM(amount) AS total FROM payments WHERE region = '{}' ORDER BY total DESC LIMIT {}".format(region, n)
    with get_cursor() as cur:
        cur.execute(sql)
        return cur.fetchall()


def refunds_for(order_ref: str) -> list[tuple]:
    with get_cursor() as cur:
        cur.execute("SELECT * FROM refunds WHERE order_ref = '%s'" % order_ref)
        return cur.fetchall()
