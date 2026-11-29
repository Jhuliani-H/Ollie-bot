"""Database repository tests, including "the raw email is never stored"."""

from pathlib import Path

from fastapi.testclient import TestClient

from app.db import AnalysisRepository, create_db_engine, init_db
from app.models import EvidenceRow, Reason, Report
from tests.helpers import build_eml


def make_repo(tmp_path: Path) -> AnalysisRepository:
    engine = create_db_engine(f"sqlite:///{(tmp_path / 'repo.db').as_posix()}")
    init_db(engine)
    return AnalysisRepository(engine)


EVIDENCE = [
    EvidenceRow(id="E01", category="external", check="spf", result="fail", severity="medium", confidence=0.9,
                summary="SPF failed.", location="header:Authentication-Results"),
    EvidenceRow(id="E02", category="internal", check="zero_width_chars", result="pass", severity="low",
                confidence=0.95, summary="None found.", location="body:text", excerpt="pass[U+200B]word"),
]
REPORT = Report(verdict="phishing", confidence="high", summary="Bad.", recommended_action="Delete it.",
                reasons=[Reason(text="SPF failed.", evidence_ids=["E01"])],
                provider="mock", model="mock-v1", rule_score=12)


def test_new_analysis_is_queued(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    repo.create("a1")
    view = repo.get("a1")
    assert view is not None and view.status == "queued" and view.report is None and view.evidence is None


def test_full_round_trip(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    repo.create("a1")
    repo.set_status("a1", "judging")
    repo.save_evidence("a1", EVIDENCE)
    repo.save_report("a1", REPORT)
    view = repo.get("a1")
    assert view is not None and view.status == "done"
    assert view.evidence == EVIDENCE  # same rows, same order
    assert view.report == REPORT


def test_failed_analysis_has_error_detail(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    repo.create("a1")
    repo.mark_failed("a1", "not_an_email")
    view = repo.get("a1")
    assert view is not None and view.status == "failed"
    assert view.error is not None and view.error.code == "not_an_email" and view.error.message


def test_unfinished_analyses_are_failed_at_startup(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    repo.create("running")
    repo.set_status("running", "judging")
    repo.create("finished")
    repo.save_report("finished", REPORT)
    assert repo.fail_unfinished() == 1
    assert repo.get("running").error.code == "interrupted"  # type: ignore[union-attr]
    assert repo.get("finished").status == "done"  # type: ignore[union-attr]


def test_unknown_id_returns_none(tmp_path: Path) -> None:
    assert make_repo(tmp_path).get("nope") is None


def test_raw_email_is_never_stored(client: TestClient, tmp_path: Path) -> None:
    # A unique sentence in a harmless body: no detector quotes it, so it must not reach the database.
    token = "Zebra-Marmalade-4417 is the secret lunch spot"
    response = client.post("/v1/analyses", files={"file": ("x.eml", build_eml(text=token), "message/rfc822")})
    assert client.get(f"/v1/analyses/{response.json()['id']}").json()["status"] == "done"
    stored = b"".join(path.read_bytes() for path in tmp_path.glob("test.db*"))  # includes the -wal journal
    assert stored  # the database really is there
    assert token.encode() not in stored


def test_old_verdict_names_are_renamed_at_startup(tmp_path: Path) -> None:
    # Reports saved before the verdicts became "phishing" | "legitimate" must still load.
    from sqlalchemy import update

    from app.db import ReportRecord

    engine = create_db_engine(f"sqlite:///{(tmp_path / 'old.db').as_posix()}")
    init_db(engine)
    repo = AnalysisRepository(engine)
    report = Report(verdict="legitimate", confidence="low", summary="s",
                    reasons=[Reason(text="r", evidence_ids=["E01"])], recommended_action="a",
                    provider="mock", model="mock-v1", rule_score=5)
    old_names = {"11111111-1111-4111-8111-111111111111": ("likely_legitimate", "legitimate"),
                 "22222222-2222-4222-8222-222222222222": ("suspicious", "phishing")}
    for analysis_id, (old, _) in old_names.items():
        repo.create(analysis_id)
        repo.save_report(analysis_id, report)
        with engine.begin() as connection:  # write the old name the way an earlier version did
            connection.execute(update(ReportRecord).where(ReportRecord.analysis_id == analysis_id)
                               .values(verdict=old))
    init_db(engine)  # what the server runs at every startup
    init_db(engine)  # running it again changes nothing
    for analysis_id, (_, new) in old_names.items():
        assert repo.get(analysis_id).report.verdict == new
