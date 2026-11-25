export function ConsoleModeNotice({mode}: {mode?: string}) {
  if (mode !== 'offline_inspection') return null;
  return <section className="notice" role="status" aria-label="离线展示范围">
    <strong>离线展示模式</strong>
    <p>可查看公开编译准备与文件回放。模型生成、检索初始化和证明任务已禁用；局部检查通过不代表严格接受。</p>
    <p>文件回放不是现场推理。当前公开需求草案仍需用户确认，未完成的证明义务继续阻断。</p>
  </section>;
}
