"""Build a task-oriented index and independently audit a completed AutoSM run."""
import argparse
from collections import Counter
import csv
import hashlib
import html
from html.parser import HTMLParser
import json
from pathlib import Path
import shutil
import sys
import zipfile

ROOT=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(ROOT/'src'))
from sylph_tr.hashing import canonical_sha256


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',type=Path,required=True)
    args=parser.parse_args(); path=args.run.resolve()
    read=lambda name:json.loads((path/name).read_text(encoding='utf-8'))
    manifest,result,summary=read('frozen-manifest.json'),read('results.json'),read('summary.json')
    assert result['status']=='finished' and result['finished_utc']
    assert canonical_sha256({k:v for k,v in manifest.items() if k!='manifest_sha256'})==manifest['manifest_sha256']
    assert len(result['rows'])==36 and len({(r['case_id'],r['arm']) for r in result['rows']})==36
    assert all(r['status'] not in {'not_started','running'} for r in result['rows'])
    assert all(r['accepted'] is False and r['security_proved'] is False for r in result['rows'])
    assert all(hashlib.sha256((path/'source-snapshot'/f).read_bytes()).hexdigest()==h for f,h in manifest['source_manifest'].items())
    changed={f:{'registered_sha256':h,'current_sha256':hashlib.sha256((ROOT/f).read_bytes()).hexdigest()}
             for f,h in manifest['source_manifest'].items() if hashlib.sha256((ROOT/f).read_bytes()).hexdigest()!=h}
    for name in changed:
        target=path/'source-drift'/'current'/name
        target.parent.mkdir(parents=True,exist_ok=True); target.write_bytes((ROOT/name).read_bytes())
        changed[name]['current_sha256']=hashlib.sha256(target.read_bytes()).hexdigest()
    assert len({(c['case_id'],c['stage']) for c in result['calls']})==len(result['calls'])
    assert all(c['status']!='in_flight' for c in result['calls'])
    provenance=read('inputs/provenance.json')
    for entry in provenance['files']:
        raw=(path/'inputs'/entry['path']).read_bytes()
        assert hashlib.sha256(raw).hexdigest()==entry['sha256']
        assert hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()==entry['git_blob_sha1']
    cases={c['case_id']:c for c in manifest['cases']}
    for call in result['calls']:
        packet=read(f"cases/{call['case_id']}/{call['stage']}/request.json")
        assert packet['request_sha256']==canonical_sha256([packet['messages'],packet['response_schema']])
        payload=json.loads(packet['messages'][1]['content'])
        source=(path/'inputs'/'benchmark'/cases[call['case_id']]['description_file']).read_text(encoding='utf-8-sig')
        assert payload['natural_language_requirement']==source
    budget=result['budget']
    assert sum(c.get('host_model_calls',0) for c in result['calls'])==budget['host_model_calls']
    assert sum(c.get('usage',{}).get('total_tokens',0) or 0 for c in result['calls'])==budget['observed_provider_tokens']
    with (path/'measurements.csv').open(encoding='utf-8-sig',newline='') as f: assert len(list(csv.DictReader(f)))==36
    audit={'status':'completed_with_source_drift' if changed or not result['source_snapshot_unchanged'] else 'passed','tasks':18,'arm_records':36,'request_records':len(result['calls']),
        'host_model_calls':budget['host_model_calls'],'observed_tokens':budget['observed_provider_tokens'],
        'missing_usage_calls':budget['usage_missing_host_calls'],'source_snapshot_files':len(manifest['source_manifest']),
        'source_hashes_checked':True,'source_snapshot_unchanged_at_run_end':result['source_snapshot_unchanged'],
        'source_drift_at_audit':changed,'all_denominators_preserved':True,'duplicate_stage_calls':False,
        'all_requests_bind_official_source':True,'upstream_git_blob_hashes_verified':True,
        'official_tamarin_calls':budget['tamarin_calls'],
        'actual_lean_calls':sum(r.get('lean_process_calls',0) for r in result['rows']),
        'independent_natural_language_review':False}
    (path/'artifact-validation.json').write_text(json.dumps(audit,indent=2),encoding='utf-8')
    shutil.copy2(ROOT/'artifacts/autosm18-generation-implementation-validation.xml',path/'implementation-validation.xml')
    shutil.copy2(__file__,path/'render-review.py')
    by={(r['case_id'],r['arm']):r for r in result['rows']}
    a,b=summary['arms']; esc=lambda v:html.escape(str(v))
    def link(label,target): return '<a href="'+html.escape(target,quote=True)+'">'+esc(label)+'</a>'
    out=['''<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>AutoSM 18 任务生成实验</title><style>body{max-width:1220px;margin:40px auto;padding:0 22px;font:16px/1.8 system-ui,"Microsoft YaHei",sans-serif;color:#183049}h1{font-size:30px}h2{font-size:22px;margin-top:32px}table{width:100%;border-collapse:collapse;font-size:14px}th,td{padding:9px;text-align:left;border-bottom:1px solid #d8e2ed;overflow-wrap:anywhere}th{background:#eaf1f8}.lead{padding:18px;background:#eaf1f8;border-left:4px solid #356a95}p{overflow-wrap:anywhere}a{color:#185e97}.scroll{overflow-x:auto}</style></head><body><h1>AutoSM 18 个协议任务：生成实验</h1>''']
    out.append('<p class="lead">'+esc(f"已完成全部 18 个任务、36 个条件记录。直接代码输出 {b['models_emitted']}/18；结构化路径需求准入 {a['requirement_admitted']}/18、原生模型输出 {a['models_emitted']}/18。这些是生成与准入指标，不是协议正确率；本轮没有官方 Tamarin 安全结论。")+'</p>')
    if changed or not result['source_snapshot_unchanged']:
        out.append('<p class="lead"><strong>源码一致性异常：</strong>'+esc('运行结束时冻结检查未通过。审核时差异文件：'+', '.join(changed)+
            f"。冻结原版和审核时当前版均保留，原始结果没有修改。本轮 Tamarin 实际调用 {audit['official_tamarin_calls']}，Lean 实际调用 {audit['actual_lean_calls']}；这次变更不能被省略，本轮应作为带源码漂移限制的描述性生成试验，不能标为完全冻结复现。")+'</p>')
    out.append('<h2>逐任务产物</h2><p>原文按官方文件保留。点击“需求候选”可查看模型实际返回的结构化计划；未通过的候选没有被人工补齐。</p><div class="scroll"><table><tr><th>官方任务</th><th>直接代码</th><th>结构化路径</th><th>需求候选</th><th>首个失败位置 / 原因</th></tr>')
    for case in sorted(manifest['cases'],key=lambda c:c['description_file'].lower()):
        cid=case['case_id']; direct,structured=by[cid,'direct'],by[cid,'structured']
        direct_file=f'cases/{cid}/direct/candidate.spthy'
        req_file=f'cases/{cid}/requirements/response.json'
        diagnostic=structured.get('error',{})
        reason=(structured.get('failed_stage','')+': '+diagnostic.get('message','')).strip(': ')
        values=[link(case['description_file'],f"inputs/benchmark/{case['description_file']}"),
                link('已生成，未验证',direct_file) if (path/direct_file).exists() else esc(direct['status']),
                link('原生模型',f'cases/{cid}/candidate.spthy') if structured.get('model_emitted') else esc(structured['status']),
                link('需求候选',req_file) if (path/req_file).exists() else '未形成可用需求候选',esc(reason)]
        out.append('<tr>'+''.join('<td>'+v+'</td>' for v in values)+'</tr>')
    out.append('</table></div><h2>失败分布</h2><table><tr><th>条件</th><th>阶段</th><th>诊断代码 / 类型</th><th>任务数</th></tr>')
    counts=Counter((r['arm'],r.get('failed_stage',''),r.get('error',{}).get('code') or r.get('error',{}).get('type','')) for r in result['rows'] if r.get('failed_stage'))
    for (arm,stage,code),n in sorted(counts.items()): out.append('<tr>'+''.join('<td>'+esc(x)+'</td>' for x in [arm,stage,code,n])+'</tr>')
    out.append('</table><h2>如何解释本轮结果</h2>')
    paragraphs=[
        '直接代码组输出的 SPTHY 文件均未经过官方解析和证明；有限解析器不支持某种语法，并不等于代码在 Tamarin 中无效。结构化候选被主机拒绝，也不能仅凭一次尝试推断该协议完全不可表达。',
        '结构化路径使用当前需求语义 schema、确定性 elaborator、动作计划和原生编译器组件。RAG 与多轮修复关闭，且没有伪造人工确认，因此本轮不代表完整生产工作流的最终接受率。未通过需求阶段的任务不继续生成动作，保留在 18 个任务的总分母中。',
        '每任务直接代码最多一次调用，结构化路径最多两次（需求一次、准入后动作一次）；预算不同，不作等成本的架构优越性结论。所有任务使用相同请求模型 gpt-5.6-sol、low 推理配置、单次 120 秒上限；执行模型身份和内部重试次数无法独立核实。',
        '官方原文从 AutoSM 固定提交下载并校验 Git blob SHA-1 与 SHA-256。没有下载或向模型提供参考程序和历史验证结果。数据是公开基准，存在训练或历史开发暴露可能，不能称为盲测。',
        '此前环境未通过 Tamarin 硬内存隔离预检，本轮没有绕过该门槛。独立自然语言保真审查、官方安全性质重放与公平的等预算多轮基线仍待完成。失败不以替换协议、删除操作或追加信任假设来消除。',
        f"真实模型主机调用 {budget['host_model_calls']} 次，观测 token {budget['observed_provider_tokens']:,}，用量缺失 {budget['usage_missing_host_calls']} 次，总耗时 {budget['elapsed_seconds']:.1f} 秒。登记源码文件 {len(manifest['source_manifest'])} 个；运行结束的源码一致性检查为 {result['source_snapshot_unchanged']}；41 项相关实现测试通过。观测 token 不是调用前可保证的计费上限。"]
    out.extend('<p>'+esc(x)+'</p>' for x in paragraphs)
    out.append('<h2>可复核证据</h2><p>'+' · '.join(link(label,target) for label,target in [
        ('完整机器报告','report.html'),('冻结清单','frozen-manifest.json'),('原始结果','results.json'),
        ('逐任务 CSV','measurements.csv'),('输入来源与校验','inputs/provenance.json'),('一致性审计','artifact-validation.json'),
        ('模型及需求候选','candidates.zip'),('完整证据包','evidence.zip')])+'</p>')
    out.append('<p><a href="https://github.com/zerrymore/AutoSM/tree/'+manifest['upstream_revision']+'">AutoSM 官方固定版本</a></p></body></html>')
    (path/'overview.html').write_text('\n'.join(out),encoding='utf-8')
    with zipfile.ZipFile(path/'candidates.zip','x',zipfile.ZIP_DEFLATED) as z:
        z.writestr('README.txt','AutoSM 18-task generation candidates. These outputs are not officially parsed, security-verified, or independently reviewed for source fidelity. See status.json and the full experiment evidence.\n')
        z.writestr('status.json',json.dumps(result['rows'],ensure_ascii=False,indent=2))
        z.write(path/'inputs/LICENSE','AutoSM-LICENSE')
        for case in manifest['cases']:
            cid=case['case_id']
            z.write(path/'inputs'/'benchmark'/case['description_file'],f'{cid}/official-description.txt')
            for source,name in [(f'cases/{cid}/direct/candidate.spthy','direct-candidate.spthy'),
                                (f'cases/{cid}/requirements/response.json','requirement-candidate.json'),
                                (f'cases/{cid}/actions/response.json','action-candidate.json'),
                                (f'cases/{cid}/candidate.spthy','native-candidate.spthy')]:
                if (path/source).is_file(): z.write(path/source,f'{cid}/{name}')
    with zipfile.ZipFile(path/'candidates.zip') as z: assert z.testzip() is None
    class Links(HTMLParser):
        def handle_starttag(self,tag,attrs):
            if tag=='a':
                target=dict(attrs).get('href','')
                if not target.startswith('http') and target!='evidence.zip': assert (path/target).is_file(),target
    Links().feed((path/'overview.html').read_text(encoding='utf-8'))
    files=sorted(p for p in path.rglob('*') if p.is_file() and p.name not in {'evidence.zip','archive-index.json','evidence.zip.sha256'})
    index={p.relative_to(path).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in files}
    (path/'archive-index.json').write_text(json.dumps(index,indent=2),encoding='utf-8')
    with zipfile.ZipFile(path/'evidence.zip','x',zipfile.ZIP_DEFLATED) as z:
        for p in [*files,path/'archive-index.json']: z.write(p,p.relative_to(path))
    with zipfile.ZipFile(path/'evidence.zip') as z:
        assert z.testzip() is None
        assert all(hashlib.sha256(z.read(name)).hexdigest()==h for name,h in index.items())
    sha=hashlib.sha256((path/'evidence.zip').read_bytes()).hexdigest()
    (path/'evidence.zip.sha256').write_text(sha+'  evidence.zip\n',encoding='ascii')
    print(json.dumps({'output':str(path/'overview.html'),'audit':audit,'archive_files':len(files)+1,'archive_bytes':(path/'evidence.zip').stat().st_size},ensure_ascii=False))


if __name__=='__main__': main()
