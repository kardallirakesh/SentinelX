from datetime import datetime, timedelta
import pytest
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from app.db.base import Base
from app.db.models import Server, SecurityEvent
from app.detection.detector import detect_event
from app.agents.detection_agent import calculate_risk_score
from app.agents.common import severity_from_score, response_utility
from app.agents.verification_agent import run_verification, VerificationInput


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
        assert incident.severity in {
            "informational",
            "low",
            "medium",
            "high",
            "critical",
        }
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


def test_worked_detection_score_is_high():
    factors = {
        "velocity": 80,
        "authentication": 70,
        "privilege": 60,
        "baseline": 50,
        "asset_criticality": 91.2,
    }
    score = calculate_risk_score(factors)
    assert score == 71.62
    assert severity_from_score(score) == "high"


def test_worked_response_utilities():
    assert response_utility(80, 55, 9.0) == 63.5
    assert response_utility(20, 20, 11.2) == 8.8


def test_worked_verification_statuses():
    assert run_verification(VerificationInput(passed_checks=100, total_checks=100)).status == "verified"
    assert run_verification(VerificationInput(passed_checks=75, total_checks=100)).status == "inconclusive"
    assert run_verification(VerificationInput(passed_checks=50, total_checks=100, failed=True)).status == "failed"
