"use client";

import {useProtocolWorkbench} from './ProtocolWorkbench';

export function DemoProtocol({disabled, onLoad}: {disabled: boolean; onLoad: () => void}) {
  const workbench = useProtocolWorkbench();
  return <details className="studio-settings"><summary>演示样例 · 签名挑战响应</summary>
    <p>载入公开、人工整理的原文与结构化需求，随后点击“生成并验证”，实际运行编译器、Lean 和 Tamarin。</p>
    <p>载入会替换当前输入。样例不包含预置证明结果；模型提取可通过普通协议输入流程另行演示。</p>
    <button type="button" disabled={disabled || workbench?.dirty} onClick={() => {
      onLoad(); workbench?.navigate('configure');
    }}>载入演示并前往生成设置</button>
    {workbench?.dirty && <p>请先保存或撤销当前审核修改。</p>}
  </details>;
}
