import json
import logging

log = logging.getLogger(__name__)


def parse_invoice(raw: str) -> dict:
    try:
        data = json.loads(raw)
        return {"id": data["id"], "amount": float(data["amount"])}
    except (ValueError, KeyError) as exc:
        log.warning("malformed invoice: %s", exc)
        raise
    except Exception:
        log.exception("unexpected failure parsing invoice")
        raise
