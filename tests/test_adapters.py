from types import SimpleNamespace

import pytest
from conftest import request

from narrowkey import adapters
from narrowkey.broker import Review
from narrowkey.policy import Denied


@pytest.fixture
def review(rig):
    return Review(
        task=rig.task,
        request=request(),
        prior=(),
        document="{}",
        maximum=300,
        nonce="0" * 32,
    )


@pytest.fixture
def openrouter(monkeypatch):
    calls = []
    reply = {"parsed": adapters.Recommendation(decision="allow"), "refusal": None}

    class Client:
        def __init__(self, **options):
            calls.append(("client", options))
            self.chat = SimpleNamespace(completions=SimpleNamespace(parse=self.parse))

        def parse(self, **request):
            calls.append(("parse", request))
            message = SimpleNamespace(**reply)
            return SimpleNamespace(choices=[SimpleNamespace(message=message)])

    monkeypatch.setattr(adapters, "OpenAI", Client)
    monkeypatch.setenv("OPENROUTER_API_KEY", "test-key")
    return SimpleNamespace(calls=calls, reply=reply)


def test_reviewer_uses_openrouter_without_data_retention(review, openrouter):
    verdict = adapters.review_model(review, "vendor/model")
    assert verdict.digest == review.digest
    assert verdict.decision == "allow"
    [(_, options), (_, sent)] = openrouter.calls
    assert options["base_url"] == "https://openrouter.ai/api/v1"
    assert options["api_key"] == "test-key"
    assert options["max_retries"] == 0
    assert sent["model"] == "vendor/model"
    assert sent["response_format"] is adapters.Recommendation
    assert sent["extra_body"] == {
        "provider": {"require_parameters": True, "data_collection": "deny"}
    }
    assert sent["messages"][1] == {"role": "user", "content": review.model_dump_json()}


@pytest.mark.parametrize(
    "reply",
    [
        {"parsed": None},
        {"refusal": "no"},
        {"parsed": adapters.Recommendation(decision="review")},
    ],
)
def test_reviewer_denies_unusable_answers(review, openrouter, reply):
    openrouter.reply.update(reply)
    with pytest.raises(Denied):
        adapters.review_model(review, "vendor/model")


def test_reviewer_needs_model_and_key(review, openrouter, monkeypatch):
    with pytest.raises(Denied):
        adapters.review_model(review, None)
    monkeypatch.delenv("OPENROUTER_API_KEY")
    with pytest.raises(Denied):
        adapters.review_model(review, "vendor/model")
    assert not openrouter.calls
