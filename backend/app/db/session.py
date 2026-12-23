from collections.abc import AsyncIterator
import logging

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.config import get_settings

logger = logging.getLogger("sentinelx.db")
settings = get_settings()
_db_url = settings.resolved_database_url()
_is_sqlite = _db_url.startswith("sqlite")

engine = create_async_engine(
    _db_url,
    future=True,
    connect_args={"timeout": 10} if _is_sqlite else {},
)


if _is_sqlite:
    @event.listens_for(engine.sync_engine, "connect")
    def _configure_sqlite_connection(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        try:
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA busy_timeout=10000")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA foreign_keys=ON")
        except Exception as exc:
            logger.debug("SQLite pragma setup skipped: %s", exc)
        finally:
            cursor.close()


SessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


async def ensure_additive_indexes() -> None:
    """Create non-destructive composite indexes for fast scan-window queries."""
    if not _is_sqlite:
        return
    statements = (
        "CREATE INDEX IF NOT EXISTS ix_security_events_server_ts ON security_events(server_id, timestamp)",
        "CREATE INDEX IF NOT EXISTS ix_server_metrics_server_ts ON server_metrics(server_id, timestamp)",
        "CREATE INDEX IF NOT EXISTS ix_scans_server_status ON scans(server_id, status)",
        "CREATE INDEX IF NOT EXISTS ix_response_actions_incident_status ON response_actions(incident_id, status)",
    )
    async with engine.begin() as conn:
        for stmt in statements:
            await conn.execute(text(stmt))


async def get_db() -> AsyncIterator[AsyncSession]:
    async with SessionLocal() as session:
        yield session
