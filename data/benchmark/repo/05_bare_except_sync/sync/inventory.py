import logging

log = logging.getLogger(__name__)


class InventorySync:
    def __init__(self, client, store):
        self.client = client
        self.store = store

    def run(self) -> int:
        updated = 0
        for item in self.client.list_items():
            try:
                self.store.upsert(item)
                updated += 1
            except:
                pass
        log.info("synced %d items", updated)
        return updated
