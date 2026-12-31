"""Unit tests for the pure-stdlib high-precision Python AST pre-analyzer."""

from __future__ import annotations

import json
import time
import urllib.request

from pr_review_agent.ast_checks import collect_ast_anchors
from pr_review_agent.config import Config
from pr_review_agent.github_client import GitHubClient
from pr_review_agent.llm_client import GeminiClient
from pr_review_agent.reviewer import review_pull_request


def test_collect_ast_anchors_detects_all_high_signal_rules() -> None:
    source = (
        "import datetime\n"
        "import hashlib\n"
        "import pickle\n"
        "import requests\n"
        "import subprocess\n"
        "import urllib.request\n"
        "import xml.etree.ElementTree as ET\n"
        "import yaml\n"
        "_cache = {}\n"
        "def f(raw, url, payload, token):\n"
        "    try:\n"
        "        data = ET.fromstring(raw)\n"
        "    except:\n"
        "        pass\n"
        "    resp = urllib.request.urlopen(url)\n"
        "    body = resp.read()\n"
        "    requests.get(url)\n"
        "    subprocess.run(raw, shell=True)\n"
        "    eval(raw)\n"
        "    pickle.loads(payload)\n"
        "    yaml.load(raw)\n"
        "    assert token\n"
        "    ts = datetime.datetime.utcnow()\n"
        "    _cache[url] = body\n"
        "    h = hashlib.md5(raw.encode()).hexdigest()\n"
        "    return data, ts, h"
    )
    all_lines = frozenset(range(1, len(source.splitlines()) + 1))
    t0 = time.perf_counter()
    anchors = collect_ast_anchors(
        {"src/app.py": source},
        valid_lines_by_file={"src/app.py": all_lines},
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 50.0
    joined = "\n".join(anchors)
    for rule_id in (
        "bare-except",
        "unsafe-xml",
        "unbounded-or-unclosed-urlopen",
        "missing-http-timeout",
        "unsafe-exec-or-deser",
        "assert-in-prod",
        "deprecated-utcnow",
        "unbounded-cache",
        "weak-crypto-or-rng",
    ):
        assert f"[ast:{rule_id}]" in joined, f"Missing anchor for {rule_id}: {joined}"


def test_collect_ast_anchors_has_zero_false_positives_on_safe_code_and_tests() -> None:
    safe_source = (
        "import datetime\n"
        "import functools\n"
        "import hashlib\n"
        "import requests\n"
        "import subprocess\n"
        "import urllib.request\n"
        "import yaml\n"
        "from defusedxml import ElementTree as SafeET\n"
        "bounded_cache = {}\n"
        "@functools.lru_cache(maxsize=64)\n"
        "def compute(x):\n"
        "    return x * 2\n"
        "def fetch_and_parse(raw, url, key):\n"
        "    try:\n"
        "        doc = SafeET.fromstring(raw)\n"
        "    except ValueError:\n"
        "        return None\n"
        "    with urllib.request.urlopen(url, timeout=5) as r:\n"
        "        body = r.read(1024)\n"
        "    requests.get(url, timeout=5)\n"
        "    subprocess.run(['echo', 'ok'], shell=False)\n"
        "    yaml.load(raw, Loader=yaml.SafeLoader)\n"
        "    ts = datetime.datetime.now(datetime.timezone.utc)\n"
        "    digest = hashlib.md5(raw.encode(), usedforsecurity=False).hexdigest()\n"
        "    if len(bounded_cache) > 100:\n"
        "        bounded_cache.clear()\n"
        "    bounded_cache[key] = body\n"
        "    return doc, ts, digest"
    )
    valid = frozenset(range(1, len(safe_source.splitlines()) + 1))
    anchors = collect_ast_anchors(
        {"src/safe.py": safe_source, "tests/test_safe.py": "def test_x():\n    assert 1 == 1\n    eval('1')\n"},
        valid_lines_by_file={"src/safe.py": valid, "tests/test_safe.py": frozenset({1, 2, 3})},
    )
    assert anchors == ()


def test_collect_ast_anchors_filters_to_diff_lines_and_caps_at_25() -> None:
    src = "\n".join(f"assert x_{i}" for i in range(40))
    anchors = collect_ast_anchors(
        {"src/many.py": src},
        valid_lines_by_file={"src/many.py": frozenset(range(1, 41))},
    )
    assert len(anchors) == 25

    scoped = collect_ast_anchors(
        {"src/many.py": src},
        valid_lines_by_file={"src/many.py": frozenset({3, 5})},
    )
    assert len(scoped) == 2
    assert "src/many.py:L3" in scoped[0]
    assert "src/many.py:L5" in scoped[1]


def test_reviewer_includes_ast_anchors_for_added_file_without_full_context() -> None:
    captured_prompts: list[str] = []

    def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        if "/contents/" in req.full_url:
            return 404, b"{}"
        if req.full_url.endswith("/pulls/21"):
            return 200, json.dumps(
                {
                    "title": "Add loader",
                    "body": "",
                    "base": {"sha": "b" * 40},
                    "head": {"sha": "a" * 40},
                    "html_url": "https://github.com/Nandan182/pr-review-agent/pull/21",
                }
            ).encode("utf-8")
        return 200, json.dumps(
            [
                {
                    "filename": "src/loader.py",
                    "status": "added",
                    "patch": "@@ -0,0 +1,2 @@\n+def run(x):\n+    return eval(x)",
                }
            ]
        ).encode("utf-8")

    def fake_gemini(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        payload = json.loads(req.data.decode("utf-8"))  # type: ignore[union-attr]
        captured_prompts.append(payload["contents"][0]["parts"][0]["text"])
        return 200, json.dumps({"candidates": [{"content": {"parts": [{"text": "[]"}]}}]}).encode("utf-8")

    cfg = Config(gemini_api_key="fake-key-only")
    assert cfg.enable_ast_checks is True
    assert Config.from_env({"ENABLE_AST_CHECKS": "0"}).enable_ast_checks is False
    review_pull_request(
        "Nandan182/pr-review-agent",
        21,
        cfg,
        github_client=GitHubClient(transport=fake_gh),
        llm_client=GeminiClient(cfg, transport=fake_gemini),
        post_comments=False,
    )
    assert len(captured_prompts) == 1
    assert "High-precision AST anchors" in captured_prompts[0]
    assert "[ast:unsafe-exec-or-deser] src/loader.py:L2" in captured_prompts[0]


def test_bom_prefix_and_generalized_cache_class_without_repo_false_positives() -> None:
    bom_source = (
        "\ufeffimport yaml\n"
        "def parse(raw):\n"
        "    try:\n"
        "        return yaml.load(raw, Loader=yaml.Loader)\n"
        "    except:\n"
        "        return {}\n"
    )
    valid_bom = frozenset(range(1, 7))
    anchors = collect_ast_anchors(
        {"src/cfg.py": bom_source},
        valid_lines_by_file={"src/cfg.py": valid_bom},
    )
    joined = "\n".join(anchors)
    assert "[ast:unsafe-exec-or-deser] src/cfg.py:L4" in joined
    assert "[ast:bare-except] src/cfg.py:L5" in joined

    cache_src = (
        "class ResponseCache:\n"
        "    def __init__(self):\n"
        "        self._entries = {}\n"
        "    def put(self, k, v):\n"
        "        self._entries[k] = v\n\n"
        "class BoundedMemo:\n"
        "    def __init__(self):\n"
        "        self._items = {}\n"
        "    def put(self, k, v):\n"
        "        if len(self._items) > 10:\n"
        "            self._items.clear()\n"
        "        self._items[k] = v\n\n"
        "class Ledger:\n"
        "    def __init__(self):\n"
        "        self._balances = {}\n"
        "    def credit(self, k, v):\n"
        "        self._balances[k] = v\n"
    )
    cache_anchors = collect_ast_anchors(
        {"src/store.py": cache_src},
        valid_lines_by_file={"src/store.py": frozenset(range(1, 20))},
    )
    assert len(cache_anchors) == 1
    assert "[ast:unbounded-cache] src/store.py:L5" in cache_anchors[0]


def test_reviewer_merges_deterministic_ast_findings_when_llm_returns_empty() -> None:
    def _make_gh(patch: str):
        def fake_gh(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
            if "/contents/" in req.full_url:
                return 404, b"{}"
            if req.full_url.endswith("/pulls/30"):
                return 200, json.dumps(
                    {
                        "title": "Add helper",
                        "body": "",
                        "base": {"sha": "b" * 40},
                        "head": {"sha": "a" * 40},
                        "html_url": "https://github.com/Nandan182/pr-review-agent/pull/30",
                    }
                ).encode("utf-8")
            return 200, json.dumps(
                [{"filename": "src/helper.py", "status": "added", "patch": patch}]
            ).encode("utf-8")

        return fake_gh

    def empty_llm(req: urllib.request.Request, timeout: int) -> tuple[int, bytes]:
        return 200, json.dumps({"candidates": [{"content": {"parts": [{"text": "[]"}]}}]}).encode("utf-8")

    # Non-reraising bare except + eval -> both deterministically emitted even when LLM returns [].
    bad_patch = (
        "@@ -0,0 +1,5 @@\n"
        "+def run(x):\n"
        "+    try:\n"
        "+        return eval(x)\n"
        "+    except:\n"
        "+        return None"
    )
    cfg = Config(gemini_api_key="fake-key-only")
    out = review_pull_request(
        "Nandan182/pr-review-agent",
        30,
        cfg,
        github_client=GitHubClient(transport=_make_gh(bad_patch)),
        llm_client=GeminiClient(cfg, transport=empty_llm),
        post_comments=False,
    )
    assert [(f.line, f.severity) for f in out.findings] == [(3, "critical"), (4, "medium")]

    # Bare except with bare raise -> NOT deterministically emitted.
    reraising_patch = (
        "@@ -0,0 +1,5 @@\n"
        "+def run(x):\n"
        "+    try:\n"
        "+        return x + 1\n"
        "+    except:\n"
        "+        raise"
    )
    out_reraise = review_pull_request(
        "Nandan182/pr-review-agent",
        30,
        cfg,
        github_client=GitHubClient(transport=_make_gh(reraising_patch)),
        llm_client=GeminiClient(cfg, transport=empty_llm),
        post_comments=False,
    )
    assert out_reraise.findings == ()

    # ENABLE_AST_CHECKS=0 disables deterministic merge as well.
    cfg_off = Config(gemini_api_key="fake-key-only", enable_ast_checks=False)
    out_off = review_pull_request(
        "Nandan182/pr-review-agent",
        30,
        cfg_off,
        github_client=GitHubClient(transport=_make_gh(bad_patch)),
        llm_client=GeminiClient(cfg_off, transport=empty_llm),
        post_comments=False,
    )
    assert out_off.findings == ()
