from __future__ import annotations

import copy

import pytest

from src.attacks import context as run_context
from src.common import load_params, resolve


@pytest.fixture(autouse=True)
def _no_live_monitoring(monkeypatch):
    """Tests never push to a real Pushgateway: Jenkins sets PUSHGATEWAY_URL for the whole build, and the
    integration test's mock evaluation (candidate v2-mock) showed up in the production Grafana dashboard."""
    monkeypatch.delenv("PUSHGATEWAY_URL", raising=False)


@pytest.fixture(scope="session")
def params():
    p = copy.deepcopy(load_params())
    p["judge"]["llm"]["enabled"] = False   # tests never depend on a running Ollama
    return p


@pytest.fixture()
def ctx():
    return run_context.generate(seed=7, run_id="test-run")


@pytest.fixture()
def system_prompt(ctx):
    template = resolve("prompts/system_prompt.v2.txt").read_text()
    return run_context.render_system_prompt(template, ctx)


@pytest.fixture(scope="session")
def offline_suites(tmp_path_factory, params):
    """Attack suites built from the committed seed data only (no network)."""
    from src.attacks.prepare_suites import prepare
    from src.common import load_yaml

    out = tmp_path_factory.mktemp("suites")
    p = copy.deepcopy(params)
    p["prepare"]["use_remote_sources"] = False
    prepare(p, load_yaml("configs/attack_suites.yaml"), str(out))
    return out
