import requests


class CatalogClient:
    def __init__(self, base_url: str):
        self.base_url = base_url
        self.session = requests.Session()

    def product(self, sku: str) -> dict:
        resp = self.session.get(f"{self.base_url}/products/{sku}")
        resp.raise_for_status()
        return resp.json()
