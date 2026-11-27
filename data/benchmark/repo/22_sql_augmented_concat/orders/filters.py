def list_orders(conn, status: str | None = None, customer: str | None = None) -> list[tuple]:
    query = "SELECT id, status, total FROM orders WHERE 1 = 1"
    if status:
        query += f" AND status = '{status}'"
    if customer:
        query += " AND customer_id = %s"
        return conn.execute(query, (customer,)).fetchall()
    return conn.execute(query).fetchall()
