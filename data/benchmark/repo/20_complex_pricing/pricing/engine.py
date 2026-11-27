def price(order: dict) -> float:
    total = 0.0
    for line in order["lines"]:
        if line["qty"] <= 0:
            continue
        unit = line["unit_price"]
        if line.get("promo") == "BOGO" and line["qty"] >= 2:
            unit *= 0.5
        elif line.get("promo") == "TEN" or line.get("promo") == "TENOFF":
            unit *= 0.9
        elif line.get("promo") == "VIP" and order.get("tier") == "gold":
            unit *= 0.8
        total += unit * line["qty"]
    if order.get("country") == "DE":
        total *= 1.19
    elif order.get("country") == "FR":
        total *= 1.20
    elif order.get("country") in ("US", "CA"):
        total *= 1.0
    if total > 1000 and not order.get("b2b"):
        total -= 25
    return round(total, 2)
