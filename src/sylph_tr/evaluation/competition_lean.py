"""Optional actual Lean checks for the prepared public candidates only."""
import json
from pathlib import Path
import re

from sylph_tr.verification.canonical_kernel_bridge import check_canonical_kernel, verify_report_binding
from sylph_tr.verification.canonical_trace_instance import export_trace_instance
from sylph_tr.verification.lean_development import LeanDevelopmentTool


def check_public_instances(report, output):
    output=Path(output).resolve()
    output.mkdir(parents=True,exist_ok=False)
    results=[]
    for row in report['cases']:
        if row['case_id'] not in {'signed-challenge','unsigned-challenge'}: continue
        request=row['request']
        kernel=check_canonical_kernel(row['projection'],row['environment'],request['semantic_action_plan'])
        verify_report_binding(kernel, row['projection'], row['environment'], request['semantic_action_plan'])
        (output/(row['case_id']+'-kernel.json')).write_text(json.dumps(kernel,ensure_ascii=False,indent=2),encoding='utf-8')
        instance=export_trace_instance(output/row['case_id'],row['source_target']['witness'])
        process=LeanDevelopmentTool().run([instance['lean_path']])
        (output/(row['case_id']+'.stdout.log')).write_text(process.stdout,encoding='utf-8')
        (output/(row['case_id']+'.stderr.log')).write_text(process.stderr,encoding='utf-8')
        text=Path(instance['lean_path']).read_text(encoding='utf-8')
        expected=text.count('#print axioms ')
        blocks=re.findall(r'depends on axioms:\s*\[([^]]*)\]',process.stdout)
        count=len(blocks)+len(re.findall(r'does not depend on any axioms',process.stdout))
        axioms={name.strip() for block in blocks for name in block.split(',') if name.strip()}
        valid=(process.returncode==0 and count==expected and axioms<={'propext','Quot.sound','Classical.choice'}
            and 'sorryAx' not in process.stdout)
        results.append({'case_id':row['case_id'],'kernel_passed':kernel['passed'],
            'kernel_authority':kernel.get('kernel_authority'),'closed_instance_passed':valid,
            'audited_declarations':count,'expected_declarations':expected,'axioms':sorted(axioms),
            'exit_code':process.returncode,'execution':process.execution,'model_sha256':row['model_sha256'],
            'observations':instance['event_observations'],'protocol_security_proved':False,'accepted':False})
    return {'cases':results,'all_checks_passed':len(results)==2 and all(
        r['kernel_passed'] and r['kernel_authority']=='lean_kernel' and r['closed_instance_passed'] for r in results),
        'scope':'finite kernel checks and nonempty constructor-core proof instances; not Tamarin security',
        'real_model_calls':0,'real_tamarin_calls':0,'accepted':False}
