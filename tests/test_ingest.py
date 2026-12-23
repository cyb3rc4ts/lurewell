import json

from lurewell.core.events import Event, EventType
from lurewell.core.spool import SpoolSink
from lurewell.ingest.normaliser import parse_line
from lurewell.ingest.service import IngestSettings, build_reader, main


def line(**changes) -> str:
    event = Event(
        type=EventType.AUTH_ATTEMPT,
        service="ssh",
        session_id="s",
        source_ip="192.0.2.1",
        source_port=1,
    )
    return json.dumps({**event.model_dump(mode="json"), **changes}) + "\n"


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def test_hostile_lines_are_rejected_or_sanitised():
    for bad in (
        b"not json",
        b"[]",
        line(source_ip="evil").encode(),
        line(timestamp="2026-01-01T00:00:00").encode(),
        line(extra="field").encode(),
        line(details={"a": "b" * 20_000}).encode(),
    ):
        assert parse_line(bad) is None
    event = parse_line(line(details={"username": "a\x1b[31m"}).encode())
    assert event and event.details["username"] == "a?[31m"


def test_offsets_survive_rotation_and_restart(tmp_path):
    settings = IngestSettings(data_dir=tmp_path)
    active = tmp_path / "spool" / "events.jsonl"
    write(active, line() + line() + '{"partial')
    assert build_reader(settings).run_once() == 2
    assert build_reader(settings).run_once() == 0
    write(active, '": 1}\n' + line())
    sealed = active.with_name("events-00000000000000000001.jsonl")
    active.rename(sealed)
    write(active, line())
    reader = build_reader(settings)
    assert reader.run_once() == 2
    assert reader.rejected == 1
    assert not sealed.exists()
    assert (tmp_path / "archive" / sealed.name).exists()


def test_archive_retention(tmp_path):
    settings = IngestSettings(data_dir=tmp_path, archive_max_files=2)
    for number in range(4):
        write(tmp_path / "spool" / f"events-{number:020d}.jsonl", line())
    assert build_reader(settings).run_once() == 4
    assert len(list((tmp_path / "archive").iterdir())) == 2


def test_command_writes_alerts(tmp_path, monkeypatch):
    monkeypatch.setenv("HP_DATA_DIR", str(tmp_path))
    write(tmp_path / "spool" / "events.jsonl", "".join(line() for _ in range(6)))
    main(["--once"])
    alerts = (tmp_path / "alerts" / "alerts.jsonl").read_text(encoding="utf-8").splitlines()
    assert [json.loads(a)["rule_id"] for a in alerts] == ["auth-bruteforce"]


async def test_rotated_names_are_never_reused(tmp_path):
    names = set()
    for _ in range(3):
        sink = SpoolSink(tmp_path, max_file_bytes=1000, max_files=50)
        sink.start()
        for _ in range(8):
            sink.emit(Event.model_validate_json(line()))
        await sink.close()
        for path in tmp_path.glob("events-*.jsonl"):
            assert path.name not in names
            names.add(path.name)
            path.unlink()
    assert names
