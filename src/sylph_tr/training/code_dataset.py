"""Reproducible RAG/code SFT collection with conservative label admission."""
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import asdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import time
import sys
import platform
import re
from importlib.metadata import version, PackageNotFoundError

from sylph_tr.hashing import canonical_sha256, text_sha256
from .code_prompt import VERSION, context_from_retrieval, generation_messages, query_from_plans, supervised_record
from .code_dataset_cases import cases, EXCLUSIONS, FAMILY, structural_signature


def sha(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1024*1024), b''):
            h.update(block)
    return h.hexdigest()


def write(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)+'\n', encoding='utf-8')


def append(path, value):
    with Path(path).open('a', encoding='utf-8', newline='\n') as stream:
        stream.write(json.dumps(value, ensure_ascii=False, separators=(',', ':'), allow_nan=False)+'\n')


def inventory_sources(root, output):
    """Register code-only assets, keeping license restrictions and no label claim."""
    path=root/'knowledge_base/paper_artifacts/20261019-v3/source_manifest.json'
    if not path.is_file():return dict(sources=0,tamarin_files=0)
    manifest=json.loads(path.read_text(encoding='utf-8'));count=0;rows=[]
    for source in manifest['sources']:
        record={k:v for k,v in source.items() if k!='files'}
        record.update(admission='candidate_pool_only',family_id=None,split=None,
            blockers=['v3_plan_pair_missing','family_isolation_unestablished'])
        append(output/'source_manifest.jsonl',record)
        append(output/'pending_samples.jsonl',dict(source_id=source.get('source_id'),
            stage='source_collection',blockers=record['blockers']))
        for f in source.get('files',[]):
            if not f.get('path','').endswith(('.spthy','.sapic')):continue
            local=root/f['local_path'];actual=sha(local) if local.is_file() else None
            rows.append(dict(source_id=source.get('source_id'),**f,actual_sha256=actual,
                bytes_verified=actual==f['sha256'],admission='candidate_pool_only',
                license_id=source.get('license_id'),family_id=None))
            count+=1
    write(output/'candidate-source-inventory.json',dict(source_manifest_sha256=sha(path),
        source_count=len(manifest['sources']),file_count=count,files=rows,
        scope='source metadata and byte checks only; not semantic pairing, license expansion or training qualification'))
    return dict(sources=len(manifest['sources']),tamarin_files=count,
        source_bytes_verified=sum(r['bytes_verified'] for r in rows))


def source_identity(root):
    files = list((root/'src/sylph_tr').rglob('*.py'))
    files += list((root/'formal').rglob('*.lean'))
    files += list((root/'tools/training').glob('*.py'))
    files += [root/'examples/lora-v7/request.json', root/'formal/lakefile.toml', root/'formal/lean-toolchain']
    return {p.relative_to(root).as_posix():sha(p) for p in sorted(files) if '.lake' not in p.parts}


def compile_label(request):
    from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
    from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
    from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
    from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
    env = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'], source_text=request['source_text'])['requirement_environment']
    env = validate_canonical_requirement_environment(env, source_text=request['source_text']).normalized
    projection = compile_semantic_action_plan(request['semantic_action_plan'], env)
    independent = lower_candidate(env, request['semantic_action_plan'], projection=projection)
    return env, projection, independent


def runtime_probe(tamarin):
    from sylph_tr.verification.bounded_process import execution_runtime_identity, _require_memory_capability
    if not tamarin:
        return dict(ready=False, reason='tamarin_not_configured', proof_calls=0)
    try:
        runtime = execution_runtime_identity(str(tamarin))
        _require_memory_capability(runtime)
        return dict(ready=True, runtime=runtime, proof_calls=0)
    except (ValueError, RuntimeError, OSError) as exc:
        return dict(ready=False, reason='proof.runtime_unsupported', diagnostic=str(exc), proof_calls=0)


def check_tools(case_dir, request, env, projection, *, tamarin, runtime, lean):
    from sylph_tr.verification.canonical_kernel_bridge import check_canonical_kernel
    from sylph_tr.verification.checker import CheckConfig, check_file
    from sylph_tr.verification.proofs import ProofConfig, run_proof
    result = dict(lean={'status':'not_run'}, tamarin={'status':'not_run'}, properties=[])
    if lean:
        result['lean'] = check_canonical_kernel(projection, env, request['semantic_action_plan'])
        write(case_dir/'lean.json', result['lean'])
    if runtime['ready']:
        checked = check_file(case_dir/'target.spthy', CheckConfig(str(tamarin),timeout_seconds=30,
            extra_args=('+RTS','-N2','-RTS')))
        result['tamarin'] = asdict(checked)
        write(case_dir/'tamarin-check.json', result['tamarin'])
        if checked.syntax_ok is True and checked.wellformed_ok is True:
            for unit in projection['compiled_protocol']['codegen_units']:
                if unit['kind'] == 'lemma':
                    proof = asdict(run_proof(case_dir/'target.spthy', unit['name'], unit['trace_quantifier'],
                        ProofConfig(str(tamarin),timeout_seconds=30,extra_args=('+RTS','-N2','-RTS'))))
                    result['properties'].append(proof)
                    write(case_dir/('proof-'+unit['name']+'.json'),proof)
    else:
        result['tamarin'] = dict(status='blocked', runtime=runtime)
        result['properties'] = [dict(lemma=u['name'],trace_quantifier=u['trace_quantifier'],
            status='not_run',reason=runtime['reason'],command=None,return_code=None,attack_trace=None)
            for u in projection['compiled_protocol']['codegen_units'] if u['kind']=='lemma']
    return result


def admission(record):
    """Tool/structure checks and fidelity are distinct; no flags are inferred."""
    blockers=[]
    for key in ('schema_and_support_passed','source_target_passed','complete_executability_coverage'):
        if record.get(key) is not True:
            blockers.append(key)
    lean=record.get('tools',{}).get('lean',{})
    if not (lean.get('passed') is True and lean.get('kernel_authority')=='lean_kernel'
            and lean.get('kernel_execution',{}).get('execution',{}).get('kernel_process_calls',0)>0):
        blockers.append('real_lean_check_required')
    tam=record.get('tools',{}).get('tamarin',{})
    if tam.get('syntax_ok') is not True or tam.get('wellformed_ok') is not True:
        blockers.append('real_tamarin_parse_and_wellformedness_required')
    properties=record.get('tools',{}).get('properties',[])
    expected=record.get('expected_properties',[])
    names=[p['lemma'] for p in properties]
    if len(names)!=len(set(names)) or set(names)!=set(expected) or not expected:
        blockers.append('complete_property_results_required')
    for p in properties:
        if p.get('trace_quantifier')=='exists-trace':
            if p.get('status')!='verified': blockers.append('executability_not_verified')
        elif p.get('status') not in {'verified','falsified'}:
            blockers.append('property_unfinished')
        elif p.get('status')=='falsified' and not p.get('attack_trace'):
            blockers.append('actual_attack_evidence_required')
    if record.get('semantic_review',{}).get('status')!='human_reviewed':
        blockers.append('semantic_review_required')
    if not record.get('tokenization_passed'):
        blockers.append('tokenization_required')
    return sorted(set(blockers))


def collect(root, output, *, count=300, snapshot=None, tokenizer_path=None, tamarin=None, lean_limit=300,
            output_budget=4096, wall_seconds=3600, check_workers=1, cohort='pilot'):
    from sylph_tr.rag.public_snapshot import validate_public_snapshot
    from sylph_tr.rag.benchmark_rag_isolation import resolve_public_rag_policy
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
    from transformers import AutoTokenizer
    output=Path(output).resolve()
    if output.exists(): raise ValueError('dataset.output_exists; use a new directory')
    if cohort not in {'pilot','composition'}:
        raise ValueError('unknown authored cohort')
    if not 1<=count<=432 or (cohort=='pilot' and count>300) or not 0<=lean_limit<=432 or not 1<=wall_seconds<=14400 or not 1<=check_workers<=4:
        raise ValueError('bounded pilot count/Lean/wall allowance invalid')
    output.mkdir(parents=True)
    started=time.monotonic()
    packages={}
    for name in ('transformers','tokenizers','torch','peft','pytest'):
        try:packages[name]=version(name)
        except PackageNotFoundError:packages[name]='not_installed'
    write(output/'build-invocation.json',dict(argv=sys.argv,python=sys.version,executable=sys.executable,
        platform=platform.platform(),packages=packages,count=count,lean_limit=lean_limit,
        output_budget=output_budget,wall_seconds=wall_seconds,check_workers=check_workers,cohort=cohort))
    frozen=source_identity(root)
    write(output/'source-identity.json',frozen)
    for rel in frozen:
        dest=output/'source-snapshot'/rel;dest.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(root/rel,dest)
    snapshot=Path(snapshot or root/'.local/rag-remediation-20261017/public-snapshot-v9').resolve()
    validated=validate_public_snapshot(root,snapshot)
    catalog=json.loads((snapshot/'catalog.json').read_text(encoding='utf-8'))
    manifest=json.loads((snapshot/'manifest.json').read_text(encoding='utf-8'))
    policy=resolve_public_rag_policy(host_manifest=manifest,additional_excluded_family_ids=EXCLUSIONS)
    write(output/'rag-snapshot/catalog.json',catalog);write(output/'rag-snapshot/manifest.json',manifest)
    write(output/'rag-snapshot/validation.json',validated)
    write(output/'retrieval-config.json',dict(snapshot_sha256=sha(snapshot/'catalog.json'),
        manifest_sha256=sha(snapshot/'manifest.json'),mode='bm25_rrf',neural_reranker=False,
        scope='public_and_atomic',excluded_families=list(EXCLUSIONS),host_prompt_max_chars=60000,
        context_limit_tokens=16384,output_reserved_tokens=output_budget,
        max_public_units=3,max_composite_operators=8,max_atomic_operators=8,
        reference_count='upper limits; actual relevant selection and budget omissions in each retrieval packet',
        rules_identity='source-identity.json binds complete retrieval implementation',
        query_inputs=['requirement_semantic_plan','semantic_action_plan'],target_access=False))
    tokenizer_path=Path(tokenizer_path or root/'.local/lora/base/Qwen2.5-Coder-7B-Instruct-c03e6d3').resolve()
    tokenizer=AutoTokenizer.from_pretrained(str(tokenizer_path),local_files_only=True,trust_remote_code=False)
    token_files={p.name:sha(p) for p in tokenizer_path.iterdir() if p.name.startswith(('tokenizer','vocab','merges','special_tokens')) and p.is_file()}
    write(output/'tokenizer-identity.json',dict(path=str(tokenizer_path),files=token_files,weights_loaded=False))
    runtime=runtime_probe(tamarin);write(output/'proof-runtime.json',runtime)
    from .code_dataset_expansion import expansion_cases
    rows=list((expansion_cases if cohort=='composition' else cases)(root,count))
    pre_seen={};duplicates=[];deduped=[]
    for row in rows:
        key=canonical_sha256({k:row['request'][k] for k in ('requirement_semantic_plan','semantic_action_plan')})
        if key in pre_seen:duplicates.append(dict(id=row['id'],duplicate_of=pre_seen[key]));continue
        pre_seen[key]=row['id'];deduped.append(row)
    rows=deduped
    write(output/'deduplication.json',dict(before_split=True,exact_duplicates=duplicates,
        unique_plan_pairs=len(rows),renaming_only_augmentation=False,
        near_duplicate_policy='coarse structural signatures plus shared ancestry; all one split'))
    structures={}
    for row in rows:
        row['structure_group']=canonical_sha256(structural_signature(row['request']))
        structures.setdefault(row['structure_group'],[]).append(row['id'])
    write(output/'structure_manifest.json',dict(method='coarse name-free operation/state/message/transcript shape',
        limit='Not a proof of semantic equivalence; every shape also shares ONE conservative ancestry split group.',
        groups=structures,group_count=len(structures)))
    write(output/'split_manifest.json',dict(version=1,seed=20261021,assignment_before_retrieval=True,
        requested_counts=dict(train=1000,validation=125,test=125),
        groups=[dict(id=FAMILY,split='train',visibility='public_development',independent_protocols=1,
            members=[r['id'] for r in rows],basis='shared SignedChallenge ancestry; all semantic variants co-located')],
        exclusions=list(EXCLUSIONS),test_isolation_established=False,
        validation_status='empty_no_independent_source_groups',test_status='empty_no_unseen_source_groups',
        paper_channel='not_loaded: family/near-duplicate isolation not established',
        duplicate_policy='exact plan+action dedup; all structural relatives conservatively in one group'))
    for name in ('train','validation','test','candidates','evaluation_inputs','source_manifest','retrieval_traces','label_checks','pending_samples'):
        (output/(name+'.jsonl')).touch()
    append(output/'source_manifest.jsonl',dict(source_id='public-signed-challenge-v3',
        path='examples/lora-v7/request.json',sha256=frozen['examples/lora-v7/request.json'],
        provenance='project-authored public development input',usage='local_project_dataset',
        external_redistribution_authorized=False,family_id=FAMILY,split='train'))
    if cohort=='composition':
        append(output/'source_manifest.jsonl',dict(source_id='authored-compositions-v1',
            path='src/sylph_tr/training/code_dataset_expansion.py',
            sha256=frozen['src/sylph_tr/training/code_dataset_expansion.py'],
            provenance='project-authored plan-first composition of SignedChallenge exchanges',
            parent_source_id='public-signed-challenge-v3',independent_source=False,
            family_id=FAMILY,split='train',usage='local_project_dataset'))
    inventory=inventory_sources(root,output)
    # Inventory external assets without promoting code-only references to labels.
    for rel,reason in [('.local/lora/v7/experiment/native_train_v7_final_data/train.jsonl','legacy_v1_requires_source_review_and_current_v3_pairs'),
        ('knowledge_base/paper_artifacts/README.md','code_collection_missing_verified_v3_pairs_and_family_isolation'),
        ('knowledge_base/verified_sketches-v2/README.md','candidate_families_without_certified_pairs')]:
        path=root/rel
        if path.is_file():
            append(output/'source_manifest.jsonl',dict(path=rel,sha256=sha(path),admission='candidate_pool_only',reason=reason))
            append(output/'pending_samples.jsonl',dict(source=rel,stage='source_collection',blockers=[reason]))
    stats=Counter();seen=set();lengths=[];lean_attempted=0;work=[]
    pool=ThreadPoolExecutor(max_workers=check_workers)
    def finish(item):
        row, directory, record, check, future = item
        if future is not None:
            try:
                check['tools']=future.result()
                if check['tools']['lean'].get('passed'):stats['lean_passed']+=1
                check['blockers']=admission(check)
            except Exception as exc:
                check.update(blockers=['tool_exception'],diagnostic=str(exc))
        stats['processed']+=1
        check['qualified']=not check['blockers']
        write(directory/'checks.json',check)
        append(output/'label_checks.jsonl',check)
        if check['qualified']:
            append(output/'train.jsonl',record);stats['qualified']+=1
        else:
            append(output/'pending_samples.jsonl',{**row,'blockers':check['blockers'],
                'checks_path':(directory/'checks.json').relative_to(output).as_posix()})
            stats['pending']+=1
        write(output/'progress.json',dict(stats=stats,elapsed_seconds=time.monotonic()-started,last_id=row['id']))
        if stats['processed']%10==0:print(json.dumps(dict(id=row['id'],stats=stats)),flush=True)
    for index,row in enumerate(rows):
        request=row.pop('request')
        if time.monotonic()-started>wall_seconds:
            append(output/'pending_samples.jsonl',{**row,'blockers':['collection_wall_budget_exhausted']});stats['unprocessed']+=1;continue
        directory=output/'cases'/row['id'];directory.mkdir(parents=True)
        write(directory/'request.json',request);write(directory/'metadata.json',row)
        identity=canonical_sha256({k:request[k] for k in ('requirement_semantic_plan','semantic_action_plan')})
        if identity in seen:
            append(output/'pending_samples.jsonl',{**row,'blockers':['duplicate_plans']});stats['duplicate']+=1;continue
        seen.add(identity)
        future=None;record=None
        check=dict(id=row['id'],plans_sha256=identity,semantic_review=dict(status='pending_human_review',
            automated_scope='independent finite source/target checks; no natural-language fidelity certificate'),accepted=False)
        try:
            env,projection,independent=compile_label(request)
            check.update(schema_and_support_passed=True,source_target_passed=True,complete_executability_coverage=True,
                executability_steps=[s['step_id'] for s in request['semantic_action_plan']['steps']],
                expected_properties=[u['name'] for u in projection['compiled_protocol']['codegen_units'] if u['kind']=='lemma'])
            target=projection['compiled_protocol']['model_spthy']
            (directory/'target.spthy').write_text(target,encoding='utf-8',newline='')
            check['target_sha256']=text_sha256(target)
            write(directory/'source-target.json',dict(source_obligations=independent['witness']['source_obligations'],
                witness_sha256=canonical_sha256(independent['witness']),full_refinement_proved=False))
            query=query_from_plans(request['requirement_semantic_plan'],request['semantic_action_plan'])
            context=prepare_retrieval_search_context(natural_language=query,candidate_id=row['id'],phase='initial',
                rag_enabled=True,requirement_environment=env,plan=request['semantic_action_plan'],
                benchmark_policy=policy,trusted_catalog=catalog,retrieval_scope='public_and_atomic')
            condition='normal' if index%10<7 else 'controlled_redundancy' if index%10<9 else 'controlled_empty'
            owned=context_from_retrieval(context,policy,request['requirement_semantic_plan'],request['semantic_action_plan'],env,condition=condition)
            messages=generation_messages(request['requirement_semantic_plan'],request['semantic_action_plan'],owned)
            record,tokens=supervised_record(messages,target,tokenizer,output_budget=output_budget)
            check.update(tokenization_passed=True,tokenization=tokens)
            row.update(rag_condition=condition,plans_sha256=identity,target_sha256=check['target_sha256'])
            write(directory/'retrieval.json',context)
            append(output/'retrieval_traces.jsonl',dict(id=row['id'],query=query,query_sha256=canonical_sha256(query),
                trace_path=str((directory/'retrieval.json').relative_to(output)).replace('\\','/'),
                trace_sha256=sha(directory/'retrieval.json'),context_sha256=context['context_sha256'],condition=condition,
                actual_rag=json.loads(record['messages'][1]['content'])['rag_context'],token_budget=tokens))
            append(output/'candidates.jsonl',dict(id=row['id'],**record))
            write(directory/'messages.json',record)
            for arm in ('with_rag','without_rag'):
                prompt=deepcopy(record['messages'][:2])
                if arm=='without_rag':
                    body=json.loads(prompt[1]['content']);body['rag_context']['references']=[]
                    prompt[1]['content']=json.dumps(body,ensure_ascii=False,separators=(',',':'))
                append(output/'evaluation_inputs.jsonl',dict(id=row['id'],condition=arm,messages=prompt,
                    messages_sha256=canonical_sha256(prompt),development_only=True))
            lengths.append(tokens);stats['candidate_messages']+=1;stats['condition:'+condition]+=1;stats['category:'+row['category']]+=1
            run_lean=lean_attempted<lean_limit
            if run_lean:lean_attempted+=1
            future=pool.submit(check_tools,directory,request,env,projection,tamarin=tamarin,runtime=runtime,lean=run_lean)
        except Exception as exc:
            check.update(blockers=[getattr(exc,'code',type(exc).__name__)],diagnostic=str(exc))
        work.append((row,directory,record,check,future))
        if len(work)>=check_workers:finish(work.pop(0))
    for item in work:finish(item)
    pool.shutdown(wait=True)
    unchanged=source_identity(root)==frozen
    if not unchanged:
        # No run with changed implementation can publish qualified labels.
        (output/'train.jsonl').write_text('',encoding='utf-8')
        stats['qualified']=0
    summary=dict(version=VERSION,cohort=cohort,created_utc=datetime.now(timezone.utc).isoformat(),stats=stats,
        requested=dict(train=1000,validation=125,test=125),actual=dict(train=stats['qualified'],validation=0,test=0),
        source_unchanged=unchanged,source_sha256=canonical_sha256(frozen),unique_plan_pairs=len(seen),
        family_count=1,independent_source_groups=1,structure_group_count=len(structures),unseen_test_groups=0,proof_runtime=runtime,
        candidate_source_inventory=inventory,
        lean_attempted=lean_attempted,paid_model_calls=0,training_runs=0,gpu_training_tested=False,
        tokenizer_files=token_files,token_lengths=length_summary(lengths),elapsed_seconds=time.monotonic()-started,
        limitations=['All authored variants share one public SignedChallenge source group.',
            'No independent family split or hidden test claimed.',
            'Pending tool checks and human semantic review prevent training admission.',
            'Historical/unsupported/unpaired literature assets remain candidate sources.',
            'No arbitrary 1000/125/125 padding; expansion waits for qualified independent source pairs.'])
    write(output/'summary.json',summary)
    write(output/'training-suggestion.json',dict(status='proposal_not_gpu_tested_not_training_authorization',
        base_model='Qwen2.5-Coder-7B-Instruct',quantization_bits=4,quantization_type='nf4',
        double_quantization=True,compute_dtype='bfloat16',micro_batch_size=1,gradient_accumulation_steps=16,
        gradient_checkpointing=True,use_cache=False,lora_rank=16,lora_alpha=32,lora_dropout=0.05,
        learning_rate=0.0001,epochs='start at 1; choose by qualified validation, not assumed 3',
        max_sequence_length=16384,packing=False,loss='assistant_only; labels[:assistant_start_token]=-100',
        gpu_fit='unmeasured; measure longest complete sample forward/backward before training',
        on_oom='new dataset version with lower whole-reference budget, or larger GPU; never truncate plan/code',
        reference='https://huggingface.co/docs/peft/developer_guides/quantization'))
    render_report(output,summary)
    write(output/'artifact_manifest.json',{p.relative_to(output).as_posix():sha(p) for p in sorted(output.rglob('*'))
        if p.is_file() and p.name!='artifact_manifest.json'})
    return summary


def length_summary(rows):
    result={}
    for key in ('input_tokens','answer_tokens','total_tokens','rag_incremental_tokens'):
        values=sorted(r[key] for r in rows)
        result[key]=dict(min=min(values),median=values[len(values)//2],p95=values[min(len(values)-1,int(len(values)*.95))],max=max(values)) if values else None
    result['whole_reference_omissions']=sum(len(r['removed_reference_sha256']) for r in rows)
    return result


def render_report(output,s):
    text=f'''# 带 RAG 的 Tamarin 代码生成数据收集报告

本轮仅构建代码生成数据，没有训练模型或调用付费模型。

合格训练/验证/测试条数：{s['actual']}。
候选与检查统计：{dict(s['stats'])}。
共 {s['unique_plan_pairs']} 个不同计划对，均属于 1 个公开 SignedChallenge 开发来源组；不是独立协议数量。
按去名称的操作、状态、消息和转录形状分为 {s['structure_group_count']} 个粗结构组，全部仍同分区。
当前没有可声明为未见家族的验证/测试组，因此对应文件保持空。

`candidates.jsonl` 是待验证消息，不能当作已合格 train.jsonl 使用。
每条请求、目标代码、检索记录、检查结果均在 cases/ 内。
Tamarin 就绪状态：{s['proof_runtime']}。
真实 Lean 尝试 {s['lean_attempted']} 次，通过 {s['stats'].get('lean_passed',0)} 次；完整逐例记录见 label_checks.jsonl。
人工语义复核尚未完成，不能用自动检查替代或声称严格接受。

RAG 使用源绑定核验通过的公开快照，通过现有 bm25_rrf、适用性与来源隔离入口检索。
先固定来源分组与保守排除，再检索；查询只来自输入计划。论文扩展通道因家族隔离未建立而不启用。
70/20/10 是预先按序号分配的正常检索、受控冗余、受控空上下文。实际数量和预算后内容以记录为准。
受控冗余只重复已准入的完整参考，不改写原文或伪造自然命中。

实际 tokenizer 长度统计：
```json
{json.dumps(s['token_lengths'],ensure_ascii=False,indent=2)}
```

4090 后续试训建议：采用当前 7B 基座、4-bit QLoRA、micro-batch 1、梯度检查点；
先用本报告最长样本实测显存。输入、参考和输出的总长度不截断，按 4K/8K/16K 长度分桶。
本轮没有测量 GPU 显存，也不保证 16K 训练可装入 24 GB。长度合同和监督起点见各条 tokenization。
具体建议见 training-suggestion.json；4-bit NF4 及量化准备方法依据 [PEFT 官方文档](https://huggingface.co/docs/peft/developer_guides/quantization)。

下一步：在通过有界运行预检的 Linux 主机重新执行工具验证；完成绑定原文/计划/目标的人工语义复核；
收集新来源家族再建立验证/测试集。现有候选应保持原字节，并在新目录保存新验证。
源码在运行期间保持一致：{s['source_unchanged']}。
目录包含源码快照、来源和 tokenizer 摘要及全部产物校验清单。
本轮构建配置：{s.get('cohort','pilot')}。pilot 为双角色单目标；composition 为 2–4 角色、2–3 个一致性目标及多密钥组合。
共同边界：主动 Dolev–Yao 攻击者、显式无密钥泄漏假设；仅静态签名和线性状态。
组合不代表真实标准协议，也没有建立独立来源测试覆盖；所有相关变体仍为同一开发家族。
代码来源候选清点：{s['candidate_source_inventory']}。这些代码没有因来源可读就晋升为训练标签。
'''
    (output/'data_report.md').write_text(text,encoding='utf-8')


def verify(output):
    output=Path(output).resolve();manifest=json.loads((output/'artifact_manifest.json').read_text(encoding='utf-8'))
    for rel,expected in manifest.items():
        original=output/rel;path=original.resolve()
        if not path.is_relative_to(output) or not path.is_file() or original.is_symlink() or sha(path)!=expected:
            raise ValueError('dataset.integrity_failure: '+rel)
    return dict(passed=True,checked_files=len(manifest),scope='artifact bytes, not proof or fidelity')


def evaluate(root, dataset, predictions, output, *, tamarin=None, lean_limit=0):
    """Evaluate supplied actual outputs; performs no model calls or fallback."""
    dataset=Path(dataset).resolve();output=Path(output).resolve()
    verify(dataset)
    if source_identity(root)!=json.loads((dataset/'source-identity.json').read_text(encoding='utf-8')):
        raise ValueError('dataset.source_changed; freeze a new evaluation cohort')
    if output.exists():raise ValueError('evaluation.output_exists')
    entries=[json.loads(line) for line in Path(predictions).read_text(encoding='utf-8').splitlines() if line.strip()]
    known={json.loads(line)['id'] for line in (dataset/'candidates.jsonl').read_text(encoding='utf-8').splitlines() if line.strip()}
    prompts={(r['id'],r['condition']):r['messages_sha256'] for r in
        (json.loads(line) for line in (dataset/'evaluation_inputs.jsonl').read_text(encoding='utf-8').splitlines() if line.strip())}
    seen=set()
    for row in entries:
        key=(row.get('id'),row.get('condition'),row.get('candidate_origin'))
        if (key in seen or key[0] not in known or key[1] not in {'with_rag','without_rag'}
            or key[2] not in {'model','compiler_reference'} or not isinstance(row.get('candidate'),str)):
            raise ValueError('evaluation.invalid_or_duplicate_output')
        if key[2]=='model' and (not isinstance(row.get('provider_identity'),str) or not row['provider_identity']
                or not isinstance(row.get('generation_config'),dict)
                or row.get('messages_sha256')!=prompts[key[:2]]):
            raise ValueError('evaluation.model_identity_config_or_prompt_receipt_missing')
        seen.add(key)
    output.mkdir(parents=True);runtime=runtime_probe(tamarin);records=[]
    from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
    for i,row in enumerate(entries):
        request=json.loads((dataset/'cases'/row['id']/'request.json').read_text(encoding='utf-8'))
        record={k:row[k] for k in ('id','condition','candidate_origin')}
        record.update(candidate_sha256=text_sha256(row['candidate']),source_target_passed=False,
            hit_token_limit=row.get('hit_token_limit'),provider_identity=row.get('provider_identity'),
            generation_config=row.get('generation_config'),accepted=False,
            complete_generation=bool(re.fullmatch(r'\s*theory\s+\w+\s+begin\b[\s\S]*\bend\s*',row['candidate']))
                and row.get('hit_token_limit') is not True,
            plan_consistency=False,goal_coverage=False,executability=None)
        directory=output/f'output-{i:04d}';directory.mkdir()
        (directory/'target.spthy').write_text(row['candidate'],encoding='utf-8',newline='')
        try:
            env,p,_=compile_label(request)
            p['compiled_protocol'].update(model_spthy=row['candidate'],model_sha256=record['candidate_sha256'],external_model_candidate=True)
            lower_candidate(env,request['semantic_action_plan'],projection=p)
            record.update(source_target_passed=True,complete_executability_coverage=True,plan_consistency=True,goal_coverage=True)
            record['tools']=check_tools(directory,request,env,p,tamarin=tamarin,runtime=runtime,lean=i<lean_limit)
            ex=[p for p in record['tools']['properties'] if p['trace_quantifier']=='exists-trace']
            if ex and all(p['status'] in {'verified','falsified'} for p in ex):
                record['executability']=all(p['status']=='verified' for p in ex)
        except Exception as exc:record['diagnostic']=str(exc)
        records.append(record)
    comparison=paired_metrics(records)
    write(output/'results.json',dict(rows=records,proof_runtime=runtime,model_calls=0,comparison=comparison,
        attribution='compiler_reference rows reported separately; uploaded origin is operator-declared',
        metric_scope='complete_generation is a source envelope check; plan/goal checks use the finite independent checker; unknown proofs are not passes'))
    return dict(outputs=len(records),source_target_passed=sum(r['source_target_passed'] for r in records),comparison=comparison)


def paired_metrics(rows):
    groups={};pairs=[];incomplete=[]
    for row in rows:
        key=(row['candidate_origin'],row.get('provider_identity'),row['id'])
        groups.setdefault(key,{})[row['condition']]=row
    for key,arms in groups.items():
        if set(arms)!={'with_rag','without_rag'} or arms['with_rag'].get('generation_config')!=arms['without_rag'].get('generation_config'):
            incomplete.append(dict(origin=key[0],provider=key[1],id=key[2],arms=list(arms)));continue
        pairs.extend(arms.values())
    metrics=[]
    for origin,provider in sorted({(r['candidate_origin'],r.get('provider_identity') or '') for r in pairs}):
        for condition in ('with_rag','without_rag'):
            selected=[r for r in pairs if r['candidate_origin']==origin and (r.get('provider_identity') or '')==provider and r['condition']==condition]
            item=dict(origin=origin,provider=provider,condition=condition,samples=len(selected))
            for metric in ('complete_generation','plan_consistency','executability','goal_coverage'):
                values=[r.get(metric) for r in selected]
                item[metric]=dict(passed=values.count(True),failed=values.count(False),unknown=values.count(None),
                    pass_fraction_all=values.count(True)/len(values))
            metrics.append(item)
    return dict(paired_cases=len(pairs)//2,unpaired=incomplete,metrics=metrics,
        cohort='public development only; no independent test estimate',model_calls=0)


def recheck(root,dataset,output,*,tamarin,reviews=None):
    """Immutable cohort replay; import explicit reviewer records, never invent them."""
    dataset=Path(dataset).resolve();output=Path(output).resolve();verify(dataset)
    if output.exists():raise ValueError('dataset.output_exists')
    if source_identity(root)!=json.loads((dataset/'source-identity.json').read_text(encoding='utf-8')):
        raise ValueError('dataset.source_changed; review a new cohort instead')
    runtime=runtime_probe(tamarin)
    review_rows=[] if reviews is None else [json.loads(line) for line in Path(reviews).read_text(encoding='utf-8').splitlines() if line.strip()]
    review_map={r['id']:r for r in review_rows}
    if len(review_map)!=len(review_rows):raise ValueError('dataset.duplicate_review')
    # Validate each supplied review against frozen bytes before starting work.
    for key,r in review_map.items():
        folder=dataset/'cases'/key
        if not folder.resolve().is_relative_to(dataset/'cases'):raise ValueError('dataset.invalid_review_id')
        check=json.loads((folder/'checks.json').read_text(encoding='utf-8'))
        if (r.get('plans_sha256')!=check['plans_sha256'] or r.get('target_sha256')!=check['target_sha256']
            or r.get('status')!='human_reviewed' or r.get('conclusion')!='faithful_to_plans'
            or any(not isinstance(r.get(k),str) or not r[k].strip() for k in ('reviewer','reviewed_utc','basis'))):
            raise ValueError('dataset.unbound_or_incomplete_review')
    output.mkdir(parents=True)
    for name in ('train','validation','test','label_checks','pending_samples'):(output/(name+'.jsonl')).touch()
    write(output/'replay.json',dict(dataset=str(dataset),dataset_manifest_sha256=sha(dataset/'artifact_manifest.json'),
        proof_runtime=runtime,review_provenance='operator-supplied, not externally identity-attested',
        reviews=review_rows,model_calls=0))
    from sylph_tr.verification.canonical_kernel_bridge import verify_report_binding
    total=0;qualified=0
    for row in (json.loads(line) for line in (dataset/'candidates.jsonl').read_text(encoding='utf-8').splitlines() if line.strip()):
        key=row['id'];old=dataset/'cases'/key;folder=output/'cases'/key;folder.mkdir(parents=True)
        check=json.loads((old/'checks.json').read_text(encoding='utf-8'))
        request=json.loads((old/'request.json').read_text(encoding='utf-8'));env,p,_=compile_label(request)
        target=(old/'target.spthy').read_text(encoding='utf-8')
        if target!=p['compiled_protocol']['model_spthy']:raise ValueError('dataset.replay_target_changed')
        (folder/'target.spthy').write_text(target,encoding='utf-8',newline='')
        old_lean=check.get('tools',{}).get('lean',{});reuse=False
        if old_lean.get('passed'):
            reuse=verify_report_binding(old_lean,p,env,request['semantic_action_plan'])
        check['tools']=check_tools(folder,request,env,p,tamarin=tamarin,runtime=runtime,lean=not reuse)
        if reuse:
            check['tools']['lean']=old_lean
            check['tools']['lean_evidence_reused_from']=str(old/'lean.json')
        if key in review_map:check['semantic_review']=review_map[key]
        check['blockers']=admission(check);check['qualified']=not check['blockers']
        append(output/'label_checks.jsonl',check);total+=1
        if check['qualified']:append(output/'train.jsonl',{'messages':row['messages']});qualified+=1
        else:append(output/'pending_samples.jsonl',dict(id=key,blockers=check['blockers']))
    result=dict(processed=total,train=qualified,validation=0,test=0,proof_runtime=runtime,
        scope='recheck of the same public development cohort; no new independent test')
    write(output/'summary.json',result)
    write(output/'artifact_manifest.json',{p.relative_to(output).as_posix():sha(p) for p in output.rglob('*') if p.is_file() and p.name!='artifact_manifest.json'})
    return result
