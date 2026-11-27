EVENTS_TABLE = "events_v2"


def recent_events(conn, account_id: int) -> list[tuple]:
    query = f"SELECT kind, ts FROM {EVENTS_TABLE} WHERE account_id = %s ORDER BY ts DESC"
    return conn.execute(query, (account_id,)).fetchall()
