from sylph_tr.benchmark.codex_cli_provider import (
    _host_only_schema_keywords,
    _transport_error_messages,
    codex_output_schema,
)


def test_codex_output_schema_wraps_root_union_and_preserves_refs() -> None:
    host = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "oneOf": [
            {
                "type": "object",
                "additionalProperties": False,
                "required": ["kind", "value"],
                "properties": {
                    "kind": {"const": "A"},
                    "value": {"$ref": "#/$defs/value"},
                },
            }
        ],
        "$defs": {"value": {"type": "integer"}},
        "x-sylph-tr-recommended-operation": "A",
    }

    transport = codex_output_schema(host)

    assert transport["type"] == "object"
    assert transport["required"] == ["result"]
    assert transport["additionalProperties"] is False
    assert transport["$defs"] == {"value": {"type": "integer"}}
    result = transport["properties"]["result"]
    assert "oneOf" not in result
    assert result["anyOf"][0]["properties"]["kind"] == {
        "const": "A",
        "type": "string",
    }
    assert "x-sylph-tr-recommended-operation" not in result


def test_codex_output_schema_keeps_object_envelope_closed() -> None:
    host = {
        "type": "object",
        "additionalProperties": False,
        "required": ["model_spthy"],
        "properties": {"model_spthy": {"type": "string", "minLength": 1}},
    }

    transport = codex_output_schema(host)

    assert transport["properties"]["result"] == host


def test_codex_output_schema_encodes_open_host_object_as_json_string() -> None:
    host = {"type": "object", "additionalProperties": True}

    transport = codex_output_schema(host)

    assert transport["additionalProperties"] is False
    assert transport["required"] == ["result_json"]
    assert transport["properties"] == {
        "result_json": {
            "type": "string",
            "description": "A JSON object serialized as a string.",
        }
    }


def test_codex_output_schema_encodes_optional_host_fields_as_json_string() -> None:
    host = {
        "type": "object",
        "additionalProperties": False,
        "required": ["kind"],
        "properties": {
            "kind": {"type": "string"},
            "optional_note": {"type": "string"},
        },
    }

    transport = codex_output_schema(host)

    assert transport["required"] == ["result_json"]


def test_codex_output_schema_keeps_unsupported_constraints_host_only() -> None:
    host = {
        "type": "object",
        "additionalProperties": False,
        "required": ["components"],
        "properties": {
            "components": {
                "type": "array",
                "items": {"type": "string"},
                "minItems": 1,
                "uniqueItems": True,
            }
        },
        "maxProperties": 1,
    }

    transport = codex_output_schema(host)
    result = transport["properties"]["result"]
    assert "maxProperties" not in result
    assert "uniqueItems" not in result["properties"]["components"]
    assert result["properties"]["components"]["minItems"] == 1
    assert host["properties"]["components"]["uniqueItems"] is True
    assert _host_only_schema_keywords(host) == ["maxProperties", "uniqueItems"]


def test_transport_error_extraction_prefers_final_api_diagnostic() -> None:
    messages = _transport_error_messages(
        [
            {"type": "error", "message": "Reconnecting..."},
            {
                "type": "turn.failed",
                "error": {"message": "Invalid schema: uniqueItems is not permitted"},
            },
        ]
    )
    assert messages[-1] == "Invalid schema: uniqueItems is not permitted"


def test_json_string_fallback_still_sends_action_schema_without_private_annotations(tmp_path, monkeypatch):
    import json
    from pathlib import Path
    import subprocess
    import sys
    from sylph_tr.benchmark.codex_cli_provider import CodexCliProvider
    host = {"type":"object","additionalProperties":False,"required":["operation"],
        "properties":{"operation":{"type":"string","enum":["send_message"]},
                      "optional_note":{"type":"string"}},
        "x-sylph-tr-private-oracle":"DO_NOT_SEND"}
    provider=CodexCliProvider(Path(sys.executable), tmp_path)
    def external(command, **kwargs):
        payload=json.loads(kwargs["input"].decode("utf-8").split("\n",1)[1])
        assert payload["result_json_schema"]["properties"]["operation"]["enum"] == ["send_message"]
        assert payload["result_json_schema"]["required"] == ["operation"]
        assert "DO_NOT_SEND" not in kwargs["input"].decode("utf-8")
        Path(command[command.index("--output-last-message")+1]).write_text(
            json.dumps({"result_json":json.dumps({"operation":"send_message"})}),encoding="utf-8")
        return subprocess.CompletedProcess(command,0,'{"type":"turn.completed","usage":{"input_tokens":10,"output_tokens":4}}\n',"")
    monkeypatch.setattr(subprocess,"run",external)
    result=provider.call_json(messages=[{"role":"user","content":"Choose an operation."}],response_schema=host,timeout_seconds=30)
    assert result == {"operation":"send_message"}
