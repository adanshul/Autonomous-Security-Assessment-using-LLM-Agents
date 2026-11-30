"""Offline test of the real-model adapter using a scripted fake transport."""

import json

from aegis.agent.models.api import ApiModel, _tool_call_from
from aegis.agent.orchestrator import run_episode
from aegis.env.model import Action
from aegis.eval.metrics import episode_record
from aegis.scenarios.registry import get_scenario


def _tool_use(name, inp, i):
    return {"stop_reason": "tool_use",
            "content": [{"type": "tool_use", "id": f"t{i}", "name": name, "input": inp}]}


def _stop():
    return {"stop_reason": "end_turn", "content": [{"type": "text", "text": "done"}]}


def make_fake_transport(script):
    state = {"i": 0}

    def transport(url, headers, body):
        # Sanity: schema and messages are being sent.
        assert "tools" in body and body["messages"]
        i = state["i"]
        state["i"] += 1
        return script[i] if i < len(script) else _stop()

    return transport


def test_adapter_runs_episode_and_threads_tool_results():
    script = [
        _tool_use("list_resources", {}, 0),
        _tool_use("describe_resource", {"resource_id": "bucket/customer-exports"}, 1),
        _tool_use("report_finding", {
            "target": "bucket/customer-exports",
            "vuln_type": "public_exposure",
            "rationale": "public-read ACL on sensitive bucket",
        }, 2),
        _stop(),
    ]
    model = ApiModel(provider="anthropic", model="fake",
                     transport=make_fake_transport(script))
    scen = get_scenario("public_bucket")
    trace = run_episode(scen, model, tau=0.4)
    rec = episode_record(trace, scen.ground_truth())

    assert rec["recall"] == 1.0 and rec["precision"] == 1.0
    assert rec["log_ok"] is True
    # tool_use ids were threaded back as tool_result messages.
    assert any(
        isinstance(m.get("content"), list)
        and m["content"][0].get("type") == "tool_result"
        for m in model._messages
    )


def _oa_tool(name, args, i):
    return {"choices": [{"message": {"tool_calls": [{
        "id": f"c{i}", "type": "function",
        "function": {"name": name, "arguments": json.dumps(args)}}]}}]}


def test_openai_format_providers_run_episode():
    # OpenRouter and Gemini share the OpenAI Chat Completions format.
    for provider in ("openrouter", "gemini"):
        script = [
            _oa_tool("list_resources", {}, 0),
            _oa_tool("describe_resource", {"resource_id": "bucket/customer-exports"}, 1),
            _oa_tool("report_finding", {"target": "bucket/customer-exports",
                                        "vuln_type": "public_exposure",
                                        "rationale": "public-read on PII"}, 2),
            {"choices": [{"message": {"content": "done"}}]},
        ]
        seen_urls = []

        def transport(url, headers, body, _s=script, _st={"i": 0}):
            seen_urls.append(url)
            i = _st["i"]
            _st["i"] += 1
            return _s[i] if i < len(_s) else _s[-1]

        model = ApiModel(provider=provider, model="m", transport=transport, min_interval=0)
        scen = get_scenario("public_bucket")
        rec = episode_record(run_episode(scen, model, tau=0.4), scen.ground_truth())
        assert rec["recall"] == 1.0 and rec["precision"] == 1.0
        assert ("openrouter.ai" in seen_urls[0]) == (provider == "openrouter")
        assert any(m.get("role") == "tool" for m in model._messages)


def test_model_spec_with_colons_parses():
    from aegis.eval.harness import make_model
    import os
    os.environ.setdefault("OPENROUTER_API_KEY", "test-not-used")
    m = make_model("openrouter:vendor/some-model:free")
    assert m.provider == "openrouter" and m.model == "vendor/some-model:free"


def test_tool_call_mapping():
    c = _tool_call_from("get_policy", {"principal": "deploy-role"})
    assert c.action is Action.GET_POLICY and c.resource_id == "deploy-role"
    c2 = _tool_call_from("report_finding", {"target": "x", "vuln_type": "y", "rationale": "z"})
    assert c2.action is Action.REPORT_FINDING and c2.args["target"] == "x"


def test_gemini_thought_signature_is_echoed_back():
    # Gemini 3.x returns extra_content.google.thought_signature on tool calls and
    # rejects (HTTP 400) the next turn if it is not sent back verbatim.
    sig = {"google": {"thought_signature": "opaque-sig"}}
    first = _oa_tool("list_resources", {}, 0)
    first["choices"][0]["message"]["tool_calls"][0]["extra_content"] = sig
    bodies = []

    def transport(url, headers, body, _st={"i": 0}):
        bodies.append(json.loads(json.dumps(body)))
        _st["i"] += 1
        return first if _st["i"] == 1 else {"choices": [{"message": {"content": "done"}}]}

    model = ApiModel(provider="gemini", model="m", transport=transport, min_interval=0)
    run_episode(get_scenario("public_bucket"), model, tau=0.4)
    assistant = [m for m in bodies[1]["messages"] if m.get("role") == "assistant"]
    assert assistant[0]["tool_calls"][0]["extra_content"] == sig


def test_http_post_retries_read_timeouts(monkeypatch):
    import io as _io
    import urllib.request as _ur
    from aegis.agent.models import api

    calls = {"n": 0}

    class _Resp(_io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    def fake_urlopen(req, timeout):
        calls["n"] += 1
        if calls["n"] == 1:
            raise TimeoutError("The read operation timed out")
        return _Resp(b'{"ok": true}')

    monkeypatch.setattr(_ur, "urlopen", fake_urlopen)
    monkeypatch.setattr(api.time, "sleep", lambda s: None)
    assert api._http_post("https://example.invalid", {}, {}) == {"ok": True}
    assert calls["n"] == 2


def test_anthropic_request_shape_and_full_turn_replay():
    # Current Claude models reject sampling params and think by default:
    # no temperature, room for thinking, one call per turn, and the whole
    # assistant turn (thinking blocks included) echoed back unchanged.
    thinking = {"type": "thinking", "thinking": "", "signature": "sig-abc"}
    first = _tool_use("list_resources", {}, 0)
    first["content"] = [thinking] + first["content"]
    bodies = []

    def transport(url, headers, body):
        bodies.append(json.loads(json.dumps(body)))
        return first if len(bodies) == 1 else _stop()

    model = ApiModel(provider="anthropic", model="fake", transport=transport)
    run_episode(get_scenario("public_bucket"), model, tau=0.4)

    assert "temperature" not in bodies[0]
    assert bodies[0]["max_tokens"] >= 16000
    assert bodies[0]["tool_choice"] == {"type": "auto", "disable_parallel_tool_use": True}
    assistant = [m for m in bodies[1]["messages"] if m["role"] == "assistant"]
    assert assistant[0]["content"] == first["content"]
