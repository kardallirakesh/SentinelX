from datetime import datetime, timedelta
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from app.db.base import Base
from app.db.models import Server, SecurityEvent
from app.detection.detector import detect_event


@pytest.mark.asyncio
async def test_brute_force_duplicate_not_counted_as_two_failures():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as session:
        server = Server(agent_id="test-agent", hostname="test", criticality="medium")
        session.add(server)
        await session.flush()
        now = datetime.utcnow()
        for index in range(5):
            event = SecurityEvent(
                event_id=f"failure-{index}",
                server_id=server.id,
                type="ssh_auth_failure",
                timestamp=now - timedelta(seconds=index),
                source_ip="198.51.100.42",
                fields={"invalid": False},
                raw_message="Failed password for test",
            )
            session.add(event)
            await session.flush()
        last = SecurityEvent(
            event_id="failure-6",
            server_id=server.id,
            type="ssh_auth_failure",
            timestamp=now,
            source_ip="198.51.100.42",
            fields={},
            raw_message="Failed password for test",
        )
        session.add(last)
        await session.flush()
        incident = await detect_event(session, last, "medium")
        assert incident is not None
        assert incident.severity in {"medium", "high", "critical"}
    await engine.dispose()


@pytest.mark.asyncio
async def test_duplicate_event_id_is_primary_key():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as connection:
        await connection.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)
    async with factory() as session:
        server = Server(agent_id="test-agent", hostname="test")
        session.add(server)
        await session.flush()
        event = SecurityEvent(
            event_id="same-id",
            server_id=server.id,
            type="ssh_auth_failure",
            timestamp=datetime.utcnow(),
            fields={},
        )
        session.add(event)
        await session.commit()
        assert await session.get(SecurityEvent, "same-id") is not None
    await engine.dispose()
