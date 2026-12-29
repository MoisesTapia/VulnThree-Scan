"""Dedicated worker for daily and manually queued Inspector synchronization."""

import logging
import time

from web import create_app
from web.extensions import db
from web.inspector.service import worker_tick


def main():
    app = create_app()
    while True:
        with app.app_context():
            try:
                worker_tick()
            except Exception:
                db.session.rollback()
                logging.exception("Inspector synchronization worker failed")
            finally:
                db.session.remove()
        time.sleep(60)


if __name__ == "__main__":
    main()
