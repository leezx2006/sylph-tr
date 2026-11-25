import {record, text} from '../lib/workflowWorkspace';

/** Raw observations remain separate from the backend's guarded acceptance. */
export function ToolExecutionSummary({workflow}: {workflow: unknown}) {
  const data = record(workflow);
  const kernel = record(data.canonical_kernel_check);
  const seals = record(data.rule_seal_report);
  const checks = record(data.static_check);
  const proofs = Array.isArray(data.proofs) ? data.proofs.map(record) : [];
  const rows = [
    ...(kernel.status ? [['形式内核 / Lean 检查', text(kernel.status)]] : []),
    ...(seals.status ? [['逐规则检查', text(seals.status)]] : []),
    ...(checks.status ? [['Tamarin 语法与良构检查', text(checks.status)]] : []),
    ...proofs.map(proof => [text(proof.lemma) || '未命名性质', text(proof.status) || 'unknown']),
  ];
  if (!rows.length) return null;
  const labels: Record<string, string> = {passed: '通过', verified: '已验证', falsified: '发现反例',
    timeout: '超时', tool_error: '工具错误', cancelled: '已取消', unknown: '尚无结论'};
  return <section className="panel" aria-label="工具执行结果">
    <h3>工具执行结果</h3>
    <p>以下为本次记录中的工具输出。完整协议安全与需求一致性仍以正式验收为准。</p>
    <dl className="compact-kv">{rows.map(([label, status], index) => <div key={`${label}-${index}`}>
      <dt>{label}</dt><dd>{labels[status] || status} <code>{status}</code></dd>
    </div>)}</dl>
  </section>;
}
