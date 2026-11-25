"""Replay retained failed patches through current cleanup; never call a provider."""
import argparse
from collections import Counter
from copy import deepcopy
import hashlib
import html
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'src'))
from sylph_tr.requirements.repair_cases import clean_patch
from sylph_tr.requirements.requirement_review_correction import apply_correction
from sylph_tr.requirements.structured_requirement_review import build_review, inherit_name_resolutions
from sylph_tr.requirements.review_auto_repair import validate_transition
from sylph_tr.requirements.repair_cases import CASE_GUIDED

RUN = ROOT / 'artifacts/autosm18-deepseek-project-20261019-run02'
PAPER = Path('D:/xwechat_files/wxid_8332053320211_268a/msg/file/2026-10/ProtoCase Case_BasedRepairforLLMGeneratedSecurityProtocol Models.pdf')


def read(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def save(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2), encoding='utf-8')


def typed_check(parent, patch, targets):
    try:
        apply_correction(parent, patch, targets)
        return dict(passed=True, outcome='typed_patch_passed')
    except (ValueError, TypeError, KeyError) as exc:
        return dict(passed=False, outcome=str(exc).split(':', 1)[0], detail=str(exc))


def full_check(parent, patch, targets):
    try:
        proposal, audit, pending = apply_correction(parent, patch, targets)
        child = build_review(parent['input'], proposal, user_targets=parent.get('inherited_user_targets', []),
            issue_decisions=parent.get('issue_decisions', []), supplement_proposals=pending)
        child['correction_audit'] = [*deepcopy(parent.get('correction_audit', [])), *audit]
        inherit_name_resolutions(parent, child)
        checks = validate_transition(parent, child, targets, strategy=CASE_GUIDED)
        return dict(passed=True, checks=checks, semantic_plan_changed=parent['semantic_plan'] != child['semantic_plan'], candidate=child)
    except (ValueError, TypeError, KeyError) as exc:
        return dict(passed=False, reason=str(exc).split(':', 1)[0], detail=str(exc))


def replay(output):
    output.mkdir(parents=True, exist_ok=True)
    records, fingerprints = [], {}
    for path in sorted((RUN / 'trials').glob('*-S/repair-result.json')):
        parent_path = path.with_name('draft-initial.json')
        parent, job = read(parent_path), read(path)
        for index, attempt in enumerate(job['rounds'], 1):
            patch = attempt.get('attempted_candidate', {}).get('failed_patch')
            if not isinstance(patch, dict) or 'patches' not in patch:
                continue
            # No old job published a successor, so each attempt binds this initial parent.
            assert attempt['parent_clarification_id'] == parent['clarification_id']
            before = typed_check(parent, patch, attempt['targets'])
            cleaned, cleanup = clean_patch(patch, parent)
            after = typed_check(parent, cleaned, attempt['targets'])
            directory = output / (path.parent.name + f'-round{index:02d}')
            directory.mkdir(exist_ok=True)
            (directory / 'parent-draft.json').write_bytes(parent_path.read_bytes())
            save(directory / 'patch-before.json', patch)
            save(directory / 'patch-after-cleanup.json', cleaned)
            save(directory / 'cleanup.json', cleanup)
            full = full_check(parent, cleaned, attempt['targets']) if after['passed'] else None
            if full and full['passed']:
                save(directory / 'candidate-for-review.json', full.pop('candidate'))
            record = dict(trial_id=path.parent.name, round=index, original_stop=job['stop_reason'],
                parent_path=parent_path.relative_to(ROOT).as_posix(), targets=attempt['targets'],
                before=before, after_cleanup=after, cleanup_operations=len(cleanup), full_review=full,
                directory=directory.name)
            save(directory / 'result.json', record)
            records.append(record)
            for source in (path, parent_path):
                fingerprints[source.relative_to(ROOT).as_posix()] = hashlib.sha256(source.read_bytes()).hexdigest()
    for relative, digest in fingerprints.items():
        assert hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == digest
    transitions = Counter((r['before']['outcome'], r['after_cleanup']['outcome']) for r in records)
    data = dict(type='offline_saved_patch_replay_not_new_model_experiment', policy='case_guided/2.0',
        saved_failed_patches=len(records), typed_pass_before=sum(r['before']['passed'] for r in records),
        typed_pass_after_cleanup=sum(r['after_cleanup']['passed'] for r in records),
        full_review_pass_after_cleanup=sum(bool(r['full_review'] and r['full_review']['passed']) for r in records),
        semantic_plan_changes_after_cleanup=sum(bool(r['full_review'] and r['full_review'].get('semantic_plan_changed')) for r in records),
        new_model_calls=0, original_experiment_data_modified=False,
        note='Typed-patch acceptance and structural proposal checks are not semantic repair success or protocol proof.',
        transitions=[dict(before=a, after=b, count=n) for (a,b),n in transitions.items()], records=records,
        original_record_sha256=fingerprints, paper=dict(path=str(PAPER), sha256=hashlib.sha256(PAPER.read_bytes()).hexdigest(),
            relevant_sections='3.3-3.5; evaluation metric in 4.1; limitations in 4.5'))
    save(output / 'replay-results.json', data)
    esc = lambda x: html.escape(str(x))
    report = ['<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>参照 ProtoCase 的修复策略改造</title>',
        '<style>body{max-width:1050px;margin:40px auto;padding:20px;font:16px/1.9 system-ui;color:#26394b}table{border-collapse:collapse;width:100%}th,td{border:1px solid #d6e0e8;padding:12px;text-align:left;vertical-align:top}th{background:#edf4f8}a{color:#246b88}li{margin:9px 0}.lead{padding:18px;background:#eff7f2}code{overflow-wrap:anywhere}</style>',
        '<h1>参照 ProtoCase 的修复策略改造</h1><p>2026-10-20 · 已接入解译草稿修复入口与控制台默认策略</p>',
        '<p class="lead">改造目标：让原文已有依据的字段纠错能够形成待审草稿，并让失败反馈进入下一轮。原始实验的 26 个任务、27 次调用和零发布修改仍保留，不回填为新策略结果。</p>',
        '<h2>从论文采用了什么</h2><table><tr><th>论文机制</th><th>项目实现</th></tr>',
        '<tr><td>错误驱动检索与案例模板</td><td>八类通用修复案例，按错误和结构相似性选例，使用与草稿相同的字段格式；不导入待测协议的参考模型。</td></tr>',
        '<tr><td>有限委派与反馈迭代</td><td>每轮请求有范围的补丁；补丁失败或产生冲突时保留父草稿，将实际拒绝原因和上次补丁送入下一轮。</td></tr>',
        '<tr><td>确定性准备与清理</td><td>准备错误特征和依赖上下文；清理重复补丁，将仅空白不同的引文定位回原文，记录改动。</td></tr>',
        '<tr><td>修复经验回存</td><td>通过完整结构检查并减少诊断的问题可保存为建议案例；排除同协议与相同源文。案例不被宣称为已证明的协议事实。</td></tr></table>',
        '<h2>修正了哪些过度限制</h2><ul>',
        '<li>允许针对选定的未确认字段，用明确原文提出纠错；不再要求先取得人工“提取遗漏”分类才可以尝试。</li>',
        '<li>允许把合法但填错的载荷引用换成正确引用；不再把“原值是已声明符号”当作必须保留它的理由。</li>',
        '<li>明确区分诊断减少与有依据的待审修改；有价值的草稿纠正不必等于诊断数量立即下降。</li>',
        '<li>首次补丁被拒绝后可以在原预算内纠正；相同无效补丁重复、范围耗尽或预算用尽仍会停止。</li></ul>',
        '<h2>旧补丁的离线回放</h2><p>重放了 '+str(data['saved_failed_patches'])+' 个留下完整失败补丁的记录，保留每项父草稿、修改前后补丁和清理记录，没有新增 DeepSeek 调用。</p>',
        '<table><tr><th>阶段</th><th>通过数</th><th>含义</th></tr>',
        '<tr><td>原补丁的类型与依据校验</td><td>'+str(data['typed_pass_before'])+'</td><td>这批记录原本就是被拒绝的补丁。</td></tr>',
        '<tr><td>确定性清理后的同项校验</td><td>'+str(data['typed_pass_after_cleanup'])+'</td><td>仅说明跨过格式或引文障碍。</td></tr>',
        '<tr><td>随后通过当前完整结构及变更检查</td><td>'+str(data['full_review_pass_after_cleanup'])+'</td><td>仍是待审候选，不代表语义已正确或安全属性已证明。</td></tr></table>',
        '<p>这三份候选均只改善引文或元数据，协议结构没有改变；它们不解决前面评审指出的原语替换和载荷错误。</p>',
        '<p>本回放不能检验新增的案例提示和第二轮反馈效果，因为没有重新采样模型。新旧策略的真实修复率需要另做同输入对照。</p>',
        '<h2>逐项回放记录</h2><table><tr><th>候选</th><th>原补丁</th><th>清理后</th><th>完整检查</th></tr>']
    for r in records:
        report.append('<tr><td><a href="'+r['directory']+'/result.json">'+esc(r['trial_id'])+'</a></td><td>'+esc(r['before']['outcome'])+'</td><td>'+esc(r['after_cleanup']['outcome'])+'</td><td>'+esc(r['full_review']['passed'] if r['full_review'] else '未进入')+'</td></tr>')
    verification = read(output/'verification.json') if (output/'verification.json').exists() else None
    if verification:
        report += ['</table><h2>相关测试</h2><p>后端 '+str(verification['backend']['passed'])+' 个用例、前端 '+str(verification['frontend']['passed'])+' 个用例通过。覆盖字段纠错、失败反馈重试、冲突回退、引文清理、案例回存、同协议排除和原预算约束。测试使用固定响应及本地 HTTP，不是实际模型修复率。</p><p><a href="verification.json">测试范围与实现文件摘要</a></p>']
    else:
        report += ['</table>']
    report += ['<h2>与论文的边界</h2><p>论文主要修复 SAPIC+ 模型，本次先用于自然语言解译后的结构草稿。当前契约不支持的通用对称加密、KEM、KDF 不能靠修复策略本身获得编译支持。论文的 ESM 是事件结构启发式，也不等于我们的双向迹对应或编译器正确性证明。</p>',
        '<p><a href="replay-results.json">完整回放数据及原记录摘要</a> · <a href="../../docs/development/requirement-auto-repair.md">新版策略说明</a> · <a href="../autosm18-deepseek-review-20261020/report.html">原实验评审报告</a></p></html>']
    (output / 'report.html').write_text('\n'.join(report), encoding='utf-8')
    print(json.dumps({k:v for k,v in data.items() if k not in ('records','original_record_sha256','paper')}, ensure_ascii=False))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, default=ROOT/'artifacts/protocase-repair-strategy-20261020')
    replay(parser.parse_args().output.resolve())
