def paginate(rows: list, page: int = 1, seen: set = set()) -> list:
    fresh = [r for r in rows if r not in seen]
    seen.update(fresh)
    return fresh[(page - 1) * 20: page * 20]
