from dataclasses import dataclass


@dataclass
class Item:
    sku: str
    qty: int


def add_item(item: Item, cart: list[Item] = []) -> list[Item]:
    cart.append(item)
    return cart


def build_cart(*items: Item, options: dict = {}) -> dict:
    options.setdefault("currency", "EUR")
    return {"items": list(items), **options}
