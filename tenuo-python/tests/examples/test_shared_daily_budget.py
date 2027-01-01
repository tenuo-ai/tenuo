"""Two workers calling at the same time cannot spend past the lead's daily allowance."""

import importlib.util
import json
import threading
from pathlib import Path

import pytest

EXAMPLE = Path(__file__).resolve().parents[2] / "examples" / "shared_daily_budget.py"
WORKERS = ("researcher", "writer")


@pytest.fixture
def example():
    spec = importlib.util.spec_from_file_location("shared_daily_budget", EXAMPLE)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def run_together(example, tmp_path):
    """Run both workers in threads, each with its own meter on one file, starting together."""

    def run(calls_before, calls_each):
        team, path = example.Team(), tmp_path / "budgets.db"
        noon = example.time.time() // example.DAY * example.DAY + example.DAY / 2
        billed, statuses = [], {name: [] for name in WORKERS}
        start = threading.Barrier(len(WORKERS), timeout=10)

        def model(request):
            response = example.mock_model(request)
            billed.append(json.loads(response.content)["usage"]["total_tokens"])
            return response

        def client(name):
            return team.client(name, example.open_meter(path, clock=lambda: noon), model)

        for name in WORKERS:
            with client(name) as http:
                for _ in range(calls_before):
                    assert example.ask(http).status_code == 200

        def work(name):
            with client(name) as http:
                start.wait()
                for _ in range(calls_each):
                    statuses[name].append(example.ask(http).status_code)

        threads = [threading.Thread(target=work, args=(name,)) for name in WORKERS]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)
        assert not any(thread.is_alive() for thread in threads)

        meter = example.open_meter(path, clock=lambda: noon)
        used = {name: meter.status(team.workers[name], [team.lead]) for name in WORKERS}
        return billed, statuses, used

    return run


@pytest.mark.parametrize("attempt", range(10))
def test_only_one_worker_gets_the_last_tokens(run_together, attempt):
    # Two calls each leave 200 of the lead's 1,000: room for one more call, not two.
    billed, statuses, used = run_together(calls_before=2, calls_each=1)

    assert sorted(statuses["researcher"] + statuses["writer"]) == [200, 403]
    assert sum(billed) == 1_000
    assert used["researcher"][0]["used"] == 1_000


@pytest.mark.parametrize("attempt", range(10))
def test_many_calls_at_once_stay_within_every_allowance(run_together, attempt):
    # Ten calls ask for 2,000 tokens in all.
    billed, statuses, used = run_together(calls_before=0, calls_each=5)

    lead = used["researcher"][0]["used"]
    assert 0 < lead <= 1_000
    assert lead == sum(billed)
    assert all(used[name][1]["used"] <= 700 for name in WORKERS)
    assert lead == sum(used[name][1]["used"] for name in WORKERS)
    assert all(len(statuses[name]) == 5 for name in WORKERS)
    assert 403 in statuses["researcher"] + statuses["writer"]


def test_the_example_runs(example, capsys):
    example.main()

    out = capsys.readouterr().out
    assert out.count("REFUSED  writer 400/700, lead 1,000/1,000") == 2  # before and after the restart
    assert "period='day', resets_at=" in out
    assert "allowed  writer 0/700, lead 0/1,000  ->  writer 200/700, lead 200/1,000" in out
