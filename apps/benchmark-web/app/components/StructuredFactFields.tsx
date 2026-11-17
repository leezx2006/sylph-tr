import type { ClarificationRecord, StructureAnswers } from "../lib/requirementClarification";

const labels: Record<string, string> = {role: "参与角色", duties: "职责", identity: "身份", instance_scope: "实例范围",
  primitive: "密码操作", actor: "执行者", inputs: "输入", key: "密钥", outputs: "输出", binds: "绑定内容", composition: "组合方式",
  scope: "作用范围", owners: "拥有者", knowers: "知晓者", uses: "用途", key_kind: "密钥类型", acquisition: "获得方式",
  trust_basis: "信任依据", knowers_complete: "已知者名单是否明确完整", paired_with: "配对密钥", holder: "持有者", values: "已知数据", when: "成立时机", message: "消息",
  sender: "发送方", receiver: "接收方", contents: "包含内容", checks: "接收检查", on_success: "成功后", on_failure: "失败后",
  repeat_condition: "重复执行条件", predicate: "检查条件", state: "状态", owner: "状态拥有者", lifecycle: "生命周期",
  initial: "是否初始存在", initialization: "初始化条件", access: "状态操作", execution_scope: "执行范围", branch: "执行分支",
  capabilities: "攻击者能力", compromise_targets: "泄露对象", conditions: "发生条件", subject: "主体", peer: "对端",
  data: "相关数据", behavior: "功能行为", exceptions: "例外条件", property: "安全性质", threats: "引用的威胁假设"};
const statuses: Record<string, string> = {specified: "已描述，待审核", not_stated: "当前提取未确定", ambiguous: "存在歧义",
  conflict: "存在冲突", not_applicable: "不适用", unsupported: "当前不支持"};
const causes: Record<string, string> = {
  source_context_missing: "选段缺少上下文：先补充来源，再形成新版本",
  source_unspecified: "来源未作规定：保留未知，或明确记录建模选择",
  representation_unsupported: "当前表示能力不足：调整建模范围或扩展支持",
  extraction_error: "提取遗漏或误解：依据原文修正",
  source_ambiguous: "来源存在歧义：先核对上下文",
  source_conflict: "来源存在冲突：核对对应陈述",
  unassessed_missing_information: "原因尚未核定：先核对来源与表示能力",
};
const buckets: Record<string, string> = {state_facts: "状态生命周期", threat_facts: "威胁假设", functional_facts: "功能行为", security_facts: "安全性质"};

export function StructuredObjectScopes({draft, answers, disabled, onChange}: {
  draft: ClarificationRecord; answers: StructureAnswers; disabled: boolean;
  onChange: (key: string, value: StructureAnswers[string]) => void;
}) {
  const objects = draft.structure?.objects ?? [];
  const sessions = objects.filter(object => object.kind === "session");
  return <details><summary>共享对象的作用范围</summary>
    {objects.map(object => {
      const key = `${object.id}/scope`;
      const cell = object.scope;
      const answer = answers[key] ?? {decision: ["specified", "not_applicable"].includes(cell.status) ? "confirm" as const : "retain" as const};
      return <fieldset key={object.id} disabled={disabled}>
        <legend>{object.name}（{object.id}）· {key}</legend>
        {object.source?.spans.map((span, index) => <blockquote key={index}>{span.quote}</blockquote>)}
        <p>范围：{cell.value ?? "尚未确定"} · {statuses[cell.status] ?? cell.status}</p>
        {cell.cause && <p>原因分类（待审核）：{causes[cell.cause] ?? "尚未核定"}</p>}
        {cell.question && <p>待核对：{cell.question}</p>}
        <label>处理方式<select value={answer.decision}
          onChange={event => onChange(key, {decision: event.target.value as StructureAnswers[string]["decision"], value: cell.value})}>
          {["specified", "not_applicable"].includes(cell.status) && <option value="confirm">确认此范围</option>}
          <option value="retain">保留未知或原有状态</option><option value="answer">明确回答或更正范围</option>
        </select></label>
        {answer.decision === "answer" && <label>所属范围<select value={String(answer.value ?? "")}
          onChange={event => onChange(key, {decision: "answer", value: event.target.value})}>
          <option value="">请选择</option><option value="protocol">整个协议</option>
          {sessions.map(session => <option key={session.id} value={session.id}>{session.name}（{session.id}）</option>)}
        </select></label>}
      </fieldset>;
    })}
  </details>;
}

export function StructuredFactFields({draft, moduleKey, answers, disabled, onChange}: {
  draft: ClarificationRecord; moduleKey: string; answers: StructureAnswers; disabled: boolean;
  onChange: (key: string, value: StructureAnswers[string]) => void;
}) {
  const objects = draft.structure?.objects ?? [];
  const display = (value: unknown): string => Array.isArray(value) ? value.map(display).join("，")
    : typeof value === "string" ? objects.find(o => o.id === value)?.name ?? value : value == null ? "尚未确定" : value ? "是" : "否";
  return <div>{Object.entries(draft.structure?.modules[moduleKey] ?? {}).map(([bucket, facts]) => <div key={bucket}>
    {bucket !== "facts" && <h5>{buckets[bucket]}</h5>}
    {facts.map(fact => <fieldset key={fact.id} disabled={disabled}>
      <legend>事实 {fact.id}</legend>
      {fact.source.spans.map((span, index) => <blockquote key={index}>{span.quote}</blockquote>)}
      <small>{fact.source.kind === "model_interpretation" ? "模型解释，需核对原文含义" : "原文提取，出处不代表解释已验证"}</small>
      {Object.entries(fact.fields).map(([field, cell]) => {
        const key = `${fact.id}/${field}`;
        const answer = answers[key] ?? {decision: ["specified", "not_applicable"].includes(cell.status) ? "confirm" as const : "retain" as const};
        const descriptor = draft.structure_fields?.[fact.kind]?.[field] ?? "text";
        const isArray = ["roles", "values", "texts", "objects", "facts"].includes(descriptor);
        const options = descriptor === "facts" ? Object.values(draft.structure?.modules ?? {}).flatMap(b => Object.values(b).flat()).map(f => ({id: f.id, name: f.id}))
          : objects.filter(o => descriptor === "roles" || descriptor === "role" ? o.kind === "role"
            : ["key", "message", "state"].includes(descriptor) ? o.kind === descriptor
            : descriptor === "scope" ? o.kind === "session" : true);
        const setValue = (value: string | string[] | boolean | null) => onChange(key, {decision: "answer", value});
        return <div key={field}>
          <p><strong>{labels[field] ?? field}</strong>：{display(cell.value)} · {statuses[cell.status] ?? cell.status}</p>
          {cell.cause && <p>原因分类（待审核）：{causes[cell.cause] ?? "尚未核定"}</p>}
          {cell.question && <p>待核对：{cell.question}</p>}
          <label>处理方式<select value={answer.decision} onChange={event => onChange(key, {decision: event.target.value as StructureAnswers[string]["decision"], value: cell.value})}>
            {["specified", "not_applicable"].includes(cell.status) && <option value="confirm">确认此字段</option>}
            <option value="retain">保留未知或原有状态</option><option value="answer">明确回答或更正此字段</option>
          </select></label>
          {answer.decision === "answer" && (descriptor === "boolean" ? <label>我的回答<select value={String(answer.value ?? "")} onChange={event => setValue(event.target.value === "" ? null : event.target.value === "true")}>
            <option value="">请选择</option><option value="true">是</option><option value="false">否</option></select></label>
            : ["text", "texts"].includes(descriptor) ? <label>我的回答<textarea value={Array.isArray(answer.value) ? answer.value.join("\n") : String(answer.value ?? "")}
              placeholder={isArray ? "每行一项；请只填写明确知道的内容" : "请填写明确知道的内容"}
              onChange={event => setValue(isArray ? event.target.value.split("\n").filter(s => s.trim()) : event.target.value)} /></label>
            : <label>引用对象<select multiple={isArray} value={isArray ? Array.isArray(answer.value) ? answer.value : [] : String(answer.value ?? "")}
              onChange={event => setValue(isArray ? Array.from(event.target.selectedOptions, o => o.value) : event.target.value)}>
              {!isArray && <option value="">请选择</option>}{descriptor === "scope" && <option value="protocol">整个协议</option>}
              {options.map(o => <option key={o.id} value={o.id}>{o.name}（{o.id}）</option>)}</select></label>)}
        </div>;
      })}
    </fieldset>)}
  </div>)}</div>;
}
