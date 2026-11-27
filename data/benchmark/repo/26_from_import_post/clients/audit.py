from requests import post

AUDIT_URL = "https://audit.internal.example/events"


def record(event: dict) -> None:
    post(AUDIT_URL, json=event)
