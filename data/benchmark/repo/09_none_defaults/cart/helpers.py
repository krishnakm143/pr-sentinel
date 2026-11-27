def merge_tags(tags: list[str] | None = None, extra: tuple[str, ...] = ()) -> list[str]:
    tags = [] if tags is None else list(tags)
    tags.extend(extra)
    return sorted(set(tags))


def with_meta(payload: dict, meta: dict | None = None) -> dict:
    return {**payload, "meta": dict(meta or {})}
