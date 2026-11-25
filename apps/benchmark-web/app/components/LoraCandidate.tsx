"use client";
import {useCallback, useEffect, useState} from "react";
import type {SylphApi} from "../lib/api";
import type {LoraRuntimeStatus, LoraGeneration} from "../lib/loraCandidate";

export function LoraCandidateControl({api, provider, onProvider, maxTokens, onMaxTokens, maxRepairs, onMaxRepairs,
  onPlan, onAvailability, disabled}: {
  api: SylphApi; provider: "compiler" | "v7_lora"; onProvider: (value: "compiler" | "v7_lora") => void;
  maxTokens: number; onMaxTokens: (value: number) => void; maxRepairs: number; onMaxRepairs: (value: number) => void;
  onPlan: (value: Record<string, unknown>) => void; onAvailability: (value: boolean) => void; disabled: boolean;
}) {
  const [runtime, setRuntime] = useState<LoraRuntimeStatus | null>(null);
  const [error, setError] = useState("");
  const [refresh, setRefresh] = useState(0);
  useEffect(() => {
    let current = true;
    const abort = new AbortController();
    api.getLoraStatus(abort.signal).then(value => {
      if (current) {setRuntime(value.runtime); setError(""); onAvailability(value.runtime.available_for_attempt);}
    }).catch(reason => {
      if (current) {setError(reason instanceof Error ? reason.message : "无法读取本机模型状态"); onAvailability(false);}
    });
    return () => {current = false; abort.abort();};
  }, [api, refresh, onAvailability]);
  const importPlan = useCallback(async (file?: File) => {
    if (!file) return;
    try {
      if (file.size > 256000) throw new Error("需求计划文件超过 256 KB。");
      const value = JSON.parse(await file.text());
      if (!value || Array.isArray(value) || value.schema_version !== "sylph-tr.requirement-semantic-plan/3.0")
        throw new Error("请选择当前 v3 需求计划 JSON；旧计划需要重新审核。");
      onPlan(value); setError("");
    } catch (reason) {setError(reason instanceof Error ? reason.message : "需求计划无法读取");}
  }, [onPlan]);
  return <fieldset className="studio-settings lora-candidate-controls" disabled={disabled}>
    <legend>协议代码生成</legend>
    <label>代码候选来源<select value={provider} onChange={event => onProvider(event.target.value as "compiler" | "v7_lora")}>
      <option value="compiler">规范编译器</option><option value="v7_lora">V7 微调模型 · 本机</option>
    </select></label>
    {provider === "v7_lora" && <div className="studio-advanced-fields">
      <p>使用已固定的需求与动作计划，调用生成 Adapter；可再使用修复 Adapter 修正代码。每份实际输出都经过相同的独立检查与验收。</p>
      <p role="status">{runtime?.available_for_attempt ? `本机依赖与文件清单可用 · ${runtime.execution_profile === "cpu_nf4" ? "CPU 推理，可能较慢" : "CUDA 推理"}` : "本机模型尚未就绪"}。文件清单可用不等于已完成推理或证明。</p>
      {runtime?.execution_profile === "cpu_nf4" && <p>CPU 部署与历史 CUDA 实验分别记录，不能直接继承历史实验结论。</p>}
      {Boolean(runtime?.blockers?.length) && <>
        <p>请先完成本机模型与推理环境配置，再刷新状态。</p>
        <details><summary>部署诊断</summary>{runtime!.blockers.map(code => <p key={code}>{code}</p>)}</details>
      </>}
      <button type="button" onClick={() => setRefresh(value => value + 1)}>刷新模型状态</button>
      <label>输出 token 上限<input type="number" min={1} max={8192} value={maxTokens} onChange={event => onMaxTokens(Number(event.target.value))} /></label>
      <label>代码修复次数<select value={maxRepairs} onChange={event => onMaxRepairs(Number(event.target.value))}>
        <option value={0}>不修复</option><option value={1}>最多一次</option></select></label>
      <p>已确认草案会提供对应需求计划。导入环境时，请另外选择同一份需求的 v3 计划；后端会核对两者一致性。</p>
      <label>对应的需求计划<input type="file" accept="application/json,.json" onChange={event => void importPlan(event.target.files?.[0])} /></label>
      <p>不会自动改写需求、切换到外部模型或用编译器结果替换失败输出。取消使用现有任务取消按钮。</p>
    </div>}
    {error && <p role="alert">{error}</p>}
  </fieldset>;
}

export function LoraExecutionReport({value}: {value: LoraGeneration}) {
  return <section aria-label="V7 模型执行记录">
    <h3>V7 生成与修复记录</h3>
    <p>候选来源：微调模型 · 编译器回退：未使用</p>
    {value.attempts.map(row => <div key={row.call_id}>
      <strong>{row.task === "repair" ? "修复 Adapter" : "生成 Adapter"}</strong>
      <p>推理：{row.status} · 独立验证：{row.verification_status ?? "尚未完成"}</p>
      {row.usage && <p>输入 {row.usage.input_tokens} token · 输出 {row.usage.output_tokens} token{row.usage.hit_token_limit ? " · 已达到输出上限" : ""}</p>}
    </div>)}
    <p>候选产出不授予严格成功资格；最终结论以上方验收状态为准。</p>
  </section>;
}
