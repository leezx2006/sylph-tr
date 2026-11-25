"use client";

import {createContext, useCallback, useContext, useMemo, useState, type ReactNode} from "react";
import {outlineLabels, type ClarificationRecord} from "../lib/requirementClarification";

export type WorkbenchStage = "input" | "review" | "confirm" | "configure" | "run" | "audit";
type Location = {stage: WorkbenchStage; category: string};
type ReviewSnapshot = {draft: ClarificationRecord | null; dirty: boolean};
type WorkbenchContextValue = Location & ReviewSnapshot & {
  navigate: (stage: WorkbenchStage, category?: string) => void;
  reportReview: (snapshot: ReviewSnapshot) => void;
};
const WorkbenchContext = createContext<WorkbenchContextValue | null>(null);

export function ProtocolWorkbenchProvider({enabled, sessionKey, initialStage, children}: {
  enabled: boolean; sessionKey: string; initialStage: WorkbenchStage; children: ReactNode;
}) {
  const [selection, setSelection] = useState<(Location & {key: string}) | null>(null);
  const [review, setReview] = useState<ReviewSnapshot>({draft: null, dirty: false});
  const location: Location = selection?.key === sessionKey ? selection : {stage: initialStage, category: "overview"};
  const navigate = useCallback((stage: WorkbenchStage, category = "overview") => {
    setSelection({key: sessionKey, stage, category});
    requestAnimationFrame(() => {
      document.getElementById("workbench-stage-title")?.focus({preventScroll: true});
      window.scrollTo({top: 0, behavior: "instant"});
    });
  }, [sessionKey]);
  const reportReview = useCallback((snapshot: ReviewSnapshot) => setReview(snapshot), []);
  const {stage, category} = location;
  const value = useMemo(() => enabled ? {stage, category, ...review, navigate, reportReview} : null,
    [enabled, stage, category, review, navigate, reportReview]);
  return <WorkbenchContext.Provider value={value}>{children}</WorkbenchContext.Provider>;
}

export function useProtocolWorkbench() { return useContext(WorkbenchContext); }

// Keep editors mounted: navigating the workbench must not discard staged edits,
// in-flight polling, or the user's explicit model authorization.
export function WorkbenchPane({stages, category, children, className = ""}: {
  stages: WorkbenchStage[]; category?: string; children: ReactNode; className?: string;
}) {
  const workbench = useProtocolWorkbench();
  return <div className={`workbench-pane ${className}`} hidden={Boolean(workbench &&
    (!stages.includes(workbench.stage) || (category && category !== workbench.category)))}>{children}</div>;
}

export function WorkbenchGo({stage, category, children, primary = false}: {
  stage: WorkbenchStage; category?: string; children: ReactNode; primary?: boolean;
}) {
  const workbench = useProtocolWorkbench();
  return workbench ? <button type="button" className={primary ? "primary" : ""}
    onClick={() => workbench.navigate(stage, category)}>{children}</button> : null;
}

const stageTitles: Record<WorkbenchStage, [string, string]> = {
  input: ["协议输入", "填写原文并提取草案，或载入已有审核记录。"],
  review: ["审核概览", "查看当前草案的问题，再逐类核对字段与原文。"],
  confirm: ["保存与确认", "先保存修改并重新检查，再明确确认当前需求版本。"],
  configure: ["生成与验证设置", "选择生成方式和验证预算，使用已确认的需求启动任务。"],
  run: ["运行与产物", "查看本次执行进度、模型、调用记录与验证证据。"],
  audit: ["结果与验收", "分别查看执行结果、安全性质和独立保真审核。"],
};

export function WorkbenchStageHeading({actions}: {actions?: ReactNode}) {
  const workbench = useProtocolWorkbench();
  if (!workbench) return null;
  const [title, description] = stageTitles[workbench.stage];
  const categoryTitle = workbench.stage === "review" && outlineLabels[workbench.category];
  return <header className="workbench-stage-heading"><div>
    <span>{workbench.stage === "review" ? "REVIEW" : "PROTOCOL WORKSPACE"}</span>
    <h1 id="workbench-stage-title" tabIndex={-1}>{categoryTitle || title}</h1>
    <p>{categoryTitle ? "选择一个对象，核对它的字段、诊断与来源依据。" : description}</p>
  </div><div className="workbench-stage-actions">{workbench.dirty && <span className="unsaved-badge">有未保存修改</span>}{actions}</div></header>;
}

export function WorkbenchNavigation() {
  const workbench = useProtocolWorkbench();
  const [expanded, setExpanded] = useState(false);
  if (!workbench) return null;
  const {stage, category, draft, dirty, navigate} = workbench;
  const button = (target: WorkbenchStage, title: string, subcategory = "overview", badge?: ReactNode) =>
    <button key={`${target}-${subcategory}`} type="button"
      aria-current={stage === target && (target !== "review" || category === subcategory) ? "page" : undefined}
      onClick={() => {navigate(target, subcategory); setExpanded(false);}}><span>{title}</span>{badge != null && <small>{badge}</small>}</button>;
  return <div className="workbench-flow-shell" data-expanded={expanded}>
    <button type="button" className="workbench-mobile-menu" aria-expanded={expanded} aria-controls="protocol-flow-navigation" onClick={() => setExpanded(value => !value)}>工作流程 · {stage === 'review' ? outlineLabels[category] || '审核概览' : stageTitles[stage][0]}<span>{expanded ? '收起' : '展开'}</span></button>
    <nav id="protocol-flow-navigation" className="workbench-flow-nav" aria-label="协议工作流">
    <div><h2>输入</h2>{button("input", "协议原文", "overview", "01")}</div>
    <div><h2>需求审核</h2>{button("review", "概览与诊断", "overview", draft?.issues?.length ?? "—")}
      {Object.entries(outlineLabels).map(([id, label]) => button("review", label, id,
        draft?.sections?.[id]?.rows?.length ?? "—"))}
      {button("confirm", "保存与确认", "overview", dirty ? "待保存" : draft?.resolution_sha256 ? "已确认" : "—")}
    </div>
    <div><h2>生成与验证</h2>{button("configure", "生成设置")}{button("run", "运行与产物")}{button("audit", "结果与验收")}</div>
  </nav></div>;
}
