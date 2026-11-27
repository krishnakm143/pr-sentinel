def parse_record(rec: dict) -> dict:
    out = {}
    if "id" in rec:
        out["id"] = int(rec["id"])
    if rec.get("type") == "a":
        out["kind"] = "alpha"
    elif rec.get("type") == "b":
        out["kind"] = "beta"
    elif rec.get("type") == "c":
        out["kind"] = "gamma"
    for tag in rec.get("tags", []):
        if tag.startswith("x-"):
            continue
        out.setdefault("tags", []).append(tag)
    if rec.get("priority") == "high" or rec.get("sla"):
        out["priority"] = 1
    if rec.get("active") and rec.get("verified"):
        out["status"] = "ok"
    return out
