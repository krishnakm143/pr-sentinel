import httpx
import requests


def notify(url: str, event: dict) -> int:
    resp = httpx.post(url, json=event, timeout=None)
    return resp.status_code


def ping(url: str) -> bool:
    return requests.get(url, timeout=5).ok
