"""Container exchange, automatic return to the predecessor and the data barrier."""
import subprocess

import pytest

from nas_engine import (NAMES, NEW, OLD, control, engine, image, ops, owned, packet, query,  # noqa: F401
                        resources, system, unhealthy)

SERVICES = list(NAMES)
SQLITE = ["ck-mcp", "worker-mcp", "openportfolio"]
BACKUP = "b" * 64


def migrate(engine, service):
    def start(item):
        query(engine.database(service), "ALTER TABLE rows ADD COLUMN added TEXT",
              "INSERT INTO schema_version VALUES (2)", "INSERT INTO rows VALUES ('new', 'x')")
        unhealthy(item)
    return start


def exchange(engine, service, target=NEW, mode=None):
    import backup
    import release
    status, state = control.read_status()
    state["pending"] = {"service": service, "action": "release", "operation": BACKUP}
    current = ops.inspect(NAMES[service])
    ops.backup(service, BACKUP, backup, release)
    result = control.exchange(service, target, current, status["services"][service], [], state, BACKUP, release,
                              mode or resources.rollback_strategy(service, target == current["Image"]))
    state["pending"] = None
    control.save(state)
    return result


@pytest.mark.parametrize("service", SERVICES)
def test_success_commits_the_new_container(engine, service):
    before = engine.running()
    result = exchange(engine, service)
    row = engine.status()["services"][service]
    assert result["status"] == "done" and result["data_changed"] is False
    assert row["managed"] and row["mounts_match"] and row["network_match"]
    assert row["current"]["image"] == NEW and row["previous"]["id"] == before[service][0]
    assert {key: value for key, value in engine.running().items() if key != service} == {
        key: value for key, value in before.items() if key != service}


@pytest.mark.parametrize("service", SERVICES)
def test_candidate_that_never_started_returns_to_the_predecessor(engine, service):
    before, state = engine.running(), engine.state()
    engine.fail["start"] = [subprocess.CalledProcessError(1, ["docker", "start"])]
    result = exchange(engine, service)
    assert result["status"] == "rolled-back" and result["reason"] == "docker-start-failed"
    assert engine.running() == before
    after = engine.state()
    assert after["current"] == state["current"] and service not in after["previous"]
    assert engine.status()["services"][service]["managed"]


@pytest.mark.parametrize("service", SQLITE)
def test_unhealthy_candidate_with_unchanged_schema_returns_automatically(engine, service):
    before = engine.running()
    engine.on_start[NAMES[service]] = unhealthy
    assert exchange(engine, service)["status"] == "rolled-back"
    assert engine.running() == before


@pytest.mark.parametrize("service", SQLITE)
def test_migrated_database_is_never_opened_by_the_older_image(engine, service):
    engine.on_start[NAMES[service]] = migrate(engine, service)
    result = exchange(engine, service)
    assert result["status"] == "held" and result["backup"] == BACKUP
    assert service not in engine.running()
    row = engine.status()["services"][service]
    assert row["attention"] == "held" and row["rollback"] == {"ready": False, "backup": BACKUP} and row["managed"]
    with pytest.raises(ops.Rejected, match="return with its backup: --target " + BACKUP):
        control.run("rollback", packet("rollback", service))
    assert service not in engine.running()


def test_unverifiable_schema_counts_as_changed(engine):
    def start(item):
        engine.database("openportfolio").write_bytes(b"SQLite format 3\0damaged")
        unhealthy(item)
    engine.on_start[NAMES["openportfolio"]] = start
    assert exchange(engine, "openportfolio")["status"] == "held"


def test_started_openclaw_image_is_held_but_a_configuration_change_returns(engine):
    engine.on_start[NAMES["openclaw"]] = unhealthy
    assert exchange(engine, "openclaw", OLD)["status"] == "rolled-back"
    ops.shutil.rmtree(str(ops.DATA / BACKUP))
    assert exchange(engine, "openclaw")["status"] == "held"


def test_operator_may_demand_a_hold(engine):
    engine.on_start[NAMES["ck-mcp"]] = unhealthy
    assert exchange(engine, "ck-mcp", OLD, "hold")["status"] == "held"


def test_worker_ledger_contract_allows_the_return(engine, monkeypatch):
    engine.items["worker-mcp"]["Config"]["Labels"] = {}
    converted = []
    monkeypatch.setattr(ops, "downgrade_worker_ledger", lambda current, previous: converted.append(current["Id"]))

    def start(item):
        migrate(engine, "worker-mcp")(item)
        item["Config"]["Labels"]["worker-mcp.ledger-downgrade"] = "3-to-2"
    engine.on_start["worker-mcp"] = start
    assert exchange(engine, "worker-mcp")["status"] == "rolled-back"
    assert len(converted) == 1


def test_failed_acceptance_returns_and_the_returned_service_is_accepted(engine, monkeypatch):
    answers = [[None, None, None], [401, 200, 200]]
    monkeypatch.setattr(resources, "ck_probe", lambda: answers.pop(0))
    before = engine.running()
    result = exchange(engine, "ck-mcp")
    assert result["status"] == "rolled-back" and result["reason"] == "OAuth acceptance failed"
    assert engine.running() == before and answers == []


def test_return_keeps_the_older_predecessor_as_rollback_target(engine):
    exchange(engine, "ck-mcp")
    older = engine.status()["services"]["ck-mcp"]["previous"]["id"]
    ops.shutil.rmtree(str(ops.DATA / BACKUP))
    engine.on_start["synology-mcp"] = unhealthy
    assert exchange(engine, "ck-mcp", image(3))["status"] == "rolled-back"
    assert engine.status()["services"]["ck-mcp"]["previous"]["id"] == older
    engine.on_start.clear()
    control.run("rollback", packet("rollback", "ck-mcp"))
    assert engine.running()["ck-mcp"] == (older, OLD)


def test_failure_during_the_return_stays_pending_for_the_operator(engine):
    engine.on_start["synology-mcp"] = unhealthy
    engine.fail["start"] = [None, subprocess.CalledProcessError(1, ["docker", "start"])]
    with pytest.raises(subprocess.CalledProcessError):
        exchange(engine, "ck-mcp")
    assert engine.state()["pending"]["service"] == "ck-mcp"
    engine.on_start.clear()
    with pytest.raises(ops.Rejected, match="unresolved"):
        control.run("restart", packet("restart", "openclaw"))
    control.run("recover", packet("recover", "ck-mcp"))
    assert engine.running()["ck-mcp"][1] == OLD and engine.status()["pending"] is None


def test_foreign_container_in_place_of_the_candidate_is_not_touched(engine):
    def start(item):
        item["Id"] = "f" * 64
        unhealthy(item)
    engine.on_start["synology-mcp"] = start
    with pytest.raises(ops.Rejected, match="unexpected replacement"):
        exchange(engine, "ck-mcp")
    assert engine.items["synology-mcp"]["Id"] == "f" * 64


@pytest.mark.parametrize("service", SQLITE)
def test_rollback_with_backup_restores_data_and_keeps_the_replaced_copy(engine, service):
    database = engine.database(service)
    database.chmod(0o640)
    before, ownership = engine.running(), owned(database)
    engine.on_start[NAMES[service]] = migrate(engine, service)
    exchange(engine, service)
    with pytest.raises(ops.Rejected, match="does not belong"):
        control.run("rollback", packet("rollback", service, "c" * 64))
    control.run("rollback", packet("rollback", service, BACKUP))
    assert engine.running() == before
    assert query(database, "SELECT value FROM rows") == [("original",)]
    assert owned(database) == ownership
    retired, = database.parent.parent.glob("nas-retired-*")
    assert ("new", "x") in query(retired / database.name, "SELECT * FROM rows")
    row = engine.status()["services"][service]
    assert row["rollback"] is None and row["attention"] is None


def test_damaged_backup_stops_before_the_service_changes(engine):
    engine.on_start[NAMES["openportfolio"]] = migrate(engine, "openportfolio")
    exchange(engine, "openportfolio")
    (ops.DATA / BACKUP / "openportfolio.tar").write_bytes(b"damaged")
    with pytest.raises(ops.Rejected, match="digest mismatch"):
        control.run("rollback", packet("rollback", "openportfolio", BACKUP))
    assert engine.status()["pending"] is None
    assert ("new", "x") in query(engine.database("openportfolio"), "SELECT * FROM rows")


def test_successful_migration_also_blocks_a_later_plain_rollback(engine):
    state = engine.state()
    state["builds"] = {"openportfolio": NEW}
    control.save(state)

    def start(item):
        query(engine.database("openportfolio"), "INSERT INTO schema_version VALUES (2)")
    engine.on_start[NAMES["openportfolio"]] = start
    operation = control.run("promote", packet("promote", "openportfolio"))["operation"]
    assert engine.status()["services"]["openportfolio"]["rollback"] == {"ready": False, "backup": operation}
    with pytest.raises(ops.Rejected, match="not proven"):
        control.run("rollback", packet("rollback", "openportfolio"))
    assert engine.running()["openportfolio"][1] == NEW


def test_reading_a_stopped_database_leaves_no_files_behind(engine):
    query(engine.database("ck-mcp"), "PRAGMA journal_mode=WAL")
    item = ops.inspect("synology-mcp")
    item["State"]["Running"] = False
    before = sorted(path.name for path in engine.data("ck-mcp").iterdir())
    assert set(resources.schemas(item)) == {"oauth.sqlite3"}
    assert sorted(path.name for path in engine.data("ck-mcp").iterdir()) == before
    assert not list(ops.DATA.glob(".schema-*"))


def test_predecessor_without_a_record_is_blocked_until_proven(engine):
    """State written before this version: OpenPortfolio's retained container predates its migration."""
    state = engine.state()
    state["builds"] = {"openportfolio": NEW}
    control.save(state)
    control.run("promote", packet("promote", "openportfolio"))
    state = engine.state()
    del state["rollback_data"]
    control.save(state)
    before = engine.running()
    with pytest.raises(ops.Rejected, match="no matching backup is recorded, deploy the wanted version"):
        control.run("rollback", packet("rollback", "openportfolio"))
    assert engine.running() == before and engine.status()["pending"] is None


def test_same_image_needs_no_record(engine):
    """A pure configuration change runs the same program, also for state of older versions."""
    before = engine.running()["worker-mcp"]
    control.run("configure", packet("configure", "worker-mcp", {"cpu_shares": 512}))
    state = engine.state()
    del state["rollback_data"]
    control.save(state)
    control.run("rollback", packet("rollback", "worker-mcp"))
    assert engine.running()["worker-mcp"] == before


def test_failed_single_action_returns_with_its_backup(engine):
    before = engine.running()
    state = engine.state()
    state["builds"] = {"openportfolio": NEW}
    control.save(state)
    engine.on_start[NAMES["openportfolio"]] = migrate(engine, "openportfolio")
    with pytest.raises(RuntimeError):
        control.run("promote", packet("promote", "openportfolio"))
    backup = engine.status()["services"]["openportfolio"]["rollback"]["backup"]
    control.run("rollback", packet("rollback", "openportfolio", backup))
    assert engine.running() == before and engine.status()["pending"] is None
    assert query(engine.database("openportfolio"), "SELECT value FROM rows") == [("original",)]


def test_restore_resumes_after_a_crash_between_the_two_renames(engine, monkeypatch):
    engine.on_start[NAMES["openportfolio"]] = migrate(engine, "openportfolio")
    exchange(engine, "openportfolio")
    before = type(engine.root).rename

    def crash(path, target):
        if path.name.startswith("nas-restore-"):
            raise KeyboardInterrupt
        return before(path, target)

    monkeypatch.setattr(type(engine.root), "rename", crash)
    with pytest.raises(KeyboardInterrupt):
        control.run("rollback", packet("rollback", "openportfolio", BACKUP))
    assert not engine.data("openportfolio").exists()
    monkeypatch.setattr(type(engine.root), "rename", before)
    control.run("rollback", packet("rollback", "openportfolio", BACKUP))
    assert engine.running()["openportfolio"][1] == OLD
    assert query(engine.database("openportfolio"), "SELECT value FROM rows") == [("original",)]
