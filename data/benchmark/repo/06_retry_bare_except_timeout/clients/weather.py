import time

import requests

BASE_URL = "https://weather.internal.example/api/v1"


def fetch_forecast(city: str, retries: int = 3) -> dict:
    for attempt in range(retries):
        try:
            resp = requests.get(f"{BASE_URL}/forecast", params={"city": city})
            resp.raise_for_status()
            return resp.json()
        except:
            time.sleep(2 ** attempt)
    raise RuntimeError(f"forecast unavailable for {city}")
