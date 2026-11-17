from sylph_tr.benchmark.codex_cli_provider import codex_output_schema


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
