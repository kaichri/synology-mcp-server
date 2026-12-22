"""SC-01: OpenPortfolio builds must use the explicitly qualified recipe revision."""
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1] / "nas-admin"
sys.path.insert(0, str(ROOT))
import local_cli as cli  # noqa: E402

ops = cli.ops
QUALIFIED = cli.RECIPE_REVISIONS["openportfolio"]
OLDER = (
    "f14cb3abcc4b68fbff0c65f66e728b186d40996f",
    "d6f28768717d68062bbaf708380a4c4aae116091",
    "87fc000969df479380507124191401576b5d0f34",
)


def fake_git(monkeypatch, resolved, dockerfile=b"FROM fixed"):
    monkeypatch.setitem(cli.RECIPES, "openportfolio", ops.digest(dockerfile))

    def git(repo, *args):
        assert args[0] in ("rev-parse", "show", "ls-tree")
        if args[0] == "rev-parse":
            return (resolved + "\n").encode()
        if args[0] == "show":
            return dockerfile
        return b""

    monkeypatch.setattr(cli, "git", git)


@pytest.mark.parametrize("revision", OLDER)
def test_sc01_source_rejects_unqualified_openportfolio_revision(monkeypatch, revision):
    fake_git(monkeypatch, revision)
    with pytest.raises(ops.Rejected, match="qualified recipe revision"):
        cli.source({"PORTFOLIO_REPO": "unused"}, "openportfolio", revision)


def test_sc01_source_also_rejects_head_that_is_not_the_pinned_revision(monkeypatch):
    fake_git(monkeypatch, "87fc000969df479380507124191401576b5d0f34")
    with pytest.raises(ops.Rejected, match="qualified recipe revision"):
        cli.source({"PORTFOLIO_REPO": "unused"}, "openportfolio", "HEAD")


def test_sc01_source_accepts_only_the_qualified_revision(monkeypatch):
    fake_git(monkeypatch, QUALIFIED)
    assert cli.source({"PORTFOLIO_REPO": "unused"}, "openportfolio", QUALIFIED)["revision"] == QUALIFIED


def plan_settings(monkeypatch):
    monkeypatch.setattr(cli, "config", lambda: {"PORTFOLIO_REPO": "unused"})


def test_sc01_implicit_build_target_uses_the_pinned_revision(monkeypatch):
    plan_settings(monkeypatch)
    requested = []
    monkeypatch.setitem(cli.RECIPES, "openportfolio", ops.digest(b"FROM fixed"))

    def git(repo, *args):
        if args[0] == "rev-parse":
            requested.append(args[-1])
            revision = QUALIFIED if args[-1] == QUALIFIED + "^{commit}" else OLDER[-1]
            return (revision + "\n").encode()
        if args[0] == "show":
            return b"FROM fixed"
        if args[0] == "ls-tree":
            return b""
        raise AssertionError(args)

    monkeypatch.setattr(cli, "git", git)
    monkeypatch.setattr(cli, "invoke", lambda settings, action: {
        "qualified": True, "pending": None, "artifacts": {}, "time": 1797000000,
        "services": {"openportfolio": {}}})
    monkeypatch.setattr(cli, "artifact_warnings", lambda settings, status: [])
    monkeypatch.setattr(sys, "argv", ["cli", "plan", "build", "openportfolio"])
    result = cli.main()
    assert requested == [QUALIFIED + "^{commit}"]
    assert result["target"] == QUALIFIED


def test_sc01_explicit_unqualified_target_fails_before_planning(monkeypatch):
    fake_git(monkeypatch, OLDER[-1])
    plan_settings(monkeypatch)
    calls = []
    monkeypatch.setattr(cli, "invoke", lambda *args: calls.append(args) or {
        "qualified": True, "pending": None, "artifacts": {}, "services": {"openportfolio": {}}})
    monkeypatch.setattr(cli, "artifact_warnings", lambda settings, status: [])
    monkeypatch.setattr(sys, "argv", [
        "cli", "plan", "build", "openportfolio", "--target", OLDER[-1]])
    with pytest.raises(ops.Rejected, match="qualified recipe revision"):
        cli.main()
    assert calls == []
