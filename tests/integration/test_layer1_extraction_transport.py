"""Actual provider adapters/store; only network and CLI process are substitutes."""
from copy import deepcopy
import io
import json
from pathlib import Path
import subprocess
from unittest.mock import patch

import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_layer1_extraction import anchored_sample
from unit.test_layer1_outline import payload, response
from sylph_tr.hashing import canonical_sha256


@pytest.mark.parametrize('provider', ['deepseek', 'codex_app_cli'])
def test_quote_transport_reaches_both_provider_wires_and_preserves_review_on_restart(tmp_path, provider):
    source, value = anchored_sample(); runtime = _runtime(tmp_path); wires = []
    def http(req, **kwargs):
        wires.append(json.loads(req.data))
        return io.BytesIO(json.dumps({'choices':[{'message':{'content':json.dumps(value)},'finish_reason':'stop'}]}).encode())
    def cli(command, **kwargs):
        wires.append(json.loads(kwargs['input'].decode('utf-8').split('\n',1)[1]))
        Path(command[command.index('--output-last-message')+1]).write_text(json.dumps({'result':value}),encoding='utf8')
        return subprocess.CompletedProcess(command,0,'{"type":"turn.completed","usage":{"input_tokens":0,"output_tokens":0}}\n','')
    try:
        with patch.object(runtime,'_codex_app_readiness',return_value={'ready':True}), patch(
            'sylph_tr.benchmark.server.urlopen',side_effect=http), patch(
            'sylph_tr.benchmark.codex_cli_provider.subprocess.run',side_effect=cli):
            try:
                draft = runtime.prepare_requirement_clarification(payload(natural_language=source,provider=provider))
            except ValueError as exc:
                pytest.fail('Production extraction still requires model-computed offsets: ' + str(exc))
        assert draft['structure']['objects'][0]['source']['spans'] == [{'start':0,'end':29,'quote':source}]
        assert draft['extraction']['transport']['raw_proposal_sha256'] == canonical_sha256(value)
        assert not draft['extraction']['transport']['semantic_fidelity_passed']
        assert vars(runtime._model_call_context) == {}
        resolved = runtime.resolve_requirement_clarification(draft['clarification_id'],response(draft))
        assert resolved['generation_input']['layer1_output']['structure']['objects'][0]['scope']['status'] == 'not_stated'
        assert not resolved['semantic_fidelity_passed'] and not resolved['accepted']
        # The model sees the original source, not analyst checks or review labels.
        sent = json.loads(wires[0]['messages'][-1]['content'])
        assert sent['natural_language_requirement'] == source
        assert sent['source_segments'] == [{'id':'source_0001','text':source}]
        assert 'reference_answer' not in sent and 'field_reviews' not in sent
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        assert restored.get_requirement_clarification(draft['clarification_id']) == resolved
        saved = restored._contract_store.load_clarification(draft['clarification_id'],'draft')
        assert saved['extraction']['transport'] == draft['extraction']['transport']
    finally:
        restored.close()


def test_invented_source_anchor_never_becomes_a_stored_review(tmp_path):
    source, value = anchored_sample(); runtime = _runtime(tmp_path)
    value['structure']['objects'][0]['source']['citation_ids'] = ['source_9999']
    try:
        with patch.object(runtime,'_call_generation_chat',return_value={'choices':[{
            'message':{'content':json.dumps(value)},'finish_reason':'stop'}]}):
            with pytest.raises(ValueError,match='extraction.schema'):
                runtime.prepare_requirement_clarification(payload(natural_language=source,provider='deepseek'))
        assert runtime.history_payload()['items'] == []
        assert vars(runtime._model_call_context) == {}
    finally:
        runtime.close()
