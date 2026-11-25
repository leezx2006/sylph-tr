Sylph-TR 单张 RTX 4090 服务器部署说明
=================================

用途：部署完整 Web 前端、API、现有 RAG 数据、Tamarin/Maude、Lean 和 V7 LoRA 推理。
目标：Linux x86_64，推荐 Ubuntu 24.04、完整 RTX 4090 24 GB、64 GB 主机内存、
至少 100 GB 可用磁盘（包括上传包、解压文件、环境和运行输出）。需要 root 或 sudo。
租赁平台的容器实例也可使用，不要求 Docker 或 systemd；必须已透传 GPU，nvidia-smi 可用。
首次安装需要访问 Ubuntu 软件源、PyPI、PyTorch、npm 和 Node.js 官方下载站。
基座、Adapter、RAG 编码器和证明工具压缩包已包含，不需要再次下载模型。

一、上传整个 sylph-tr-4090-rag-20261020.tar.gz 和同名 .sha256 文件到服务器

  sha256sum --check sylph-tr-4090-rag-20261020.tar.gz.sha256
  tar -xzf sylph-tr-4090-rag-20261020.tar.gz
  cd sylph-tr-4090-rag-20261020
  bash deploy/linux4090/deploy.sh

脚本安装两个独立 Python 环境、固定 Node/pnpm、原生证明工具，构建 Lean 和 Node
生产前端，校验实际文件和 CUDA/BF16，再启动服务。请等待安装命令退出后再关闭 SSH。
旧神经索引绑定 Windows、Python 和编码实现，安装脚本会用包内编码器及 34,093 份
源文档，在服务器真实重建神经索引并执行检索检查；可能需要较长时间，进度会持续打印。
这一步使用 CPU，不调用付费模型，不修改旧索引的合同或哈希来冒充兼容。
模型环境 .venv-lora 与 API/RAG 环境 .venv-vector 分开，避免 hub/tokenizers 依赖冲突。
如安装中断，重新运行同一命令；已存在的口令和配置保留，不覆盖模型与历史实验结果。
缺少驱动、源不可达、哈希不符、构建或检查失败会明确停止，按原始错误处理后重试。

本次另附论文检索集合：2,162 份去重代码文件，其中 589 份是 Tamarin 源文件。
包内同时保留来源信息与许可证，待确认许可的代码不纳入。文件 BM25 是论文通道的
默认检索方式；机制 BM25、文件神经/混合、机制神经/混合是可选对照。
全局 RAG 的神经索引与论文通道分别管理，切换论文模式不会改变全局通道。

二、打开控制台

默认 Web 127.0.0.1:3000，后端 127.0.0.1:8788。可在自己的电脑建立 SSH 转发：

  ssh -L 3000:127.0.0.1:3000 用户名@服务器地址 -p SSH端口

浏览器访问 http://127.0.0.1:3000，查看服务器上的登录口令文件并填入页面：

  cat .local/console-auth/browser-session-token.txt

若租赁平台要求 Web 监听所有网卡，在安装完成后使用：

  bash deploy/linux4090/deploy.sh stop
  bash deploy/linux4090/deploy.sh start --host 0.0.0.0 --port 3000

随后使用平台的端口映射或 HTTPS 入口。远程部署不启用自动登录，后端令牌不下发到浏览器。

三、启用自然语言上游规划

V7 LoRA 的输入是已经确定的结构化需求和动作计划，输出是 Tamarin 代码候选。
仅启动 LoRA 不会提供完整的自然语言到结构化计划模型。若要使用已有 DeepSeek 上游，
在服务器编辑 .local/server-deployment/provider.env，填写自己的 DEEPSEEK_API_KEY，
然后 stop/start 重启。包内没有原电脑的 API 密钥，也不会主动调用付费模型。
受信任务注册、需求确认和独立语义保真公钥仍按项目原有要求配置；部署脚本不生成这些
信任凭证。未配置的能力会如实显示未就绪，服务启动不等于任意协议已经通过安全验收。

四、常用命令

  bash deploy/linux4090/deploy.sh status
  bash deploy/linux4090/deploy.sh check
  bash deploy/linux4090/deploy.sh smoke
  bash deploy/linux4090/deploy.sh stop
  bash deploy/linux4090/deploy.sh start

check 验证权重、依赖、RAG、原生证明资源限制，读取服务实际健康状态；不做模型推理。
smoke 才显式运行一次真实 7B+LoRA 候选生成，最多 4096 输出 token、900 秒，保留原始
输入、输出、失败和检查报告。输出截断或候选验收失败不伪装成成功，不使用编译器代答。
日志：.local/server-deployment/logs/api.log 和 web.log。
模型结果：.local/server-deployment/gpu-smoke-*。
普通 API 与模型工作流串行使用单卡，当前 CUDA 模型采用 one_shot，不支持 GPU 常驻池。
服务器重启后重新运行 start；脚本没有注册开机自启。

五、RAG 配置与对照入口

安装后，论文通道已使用包内完整文件 BM25。查看计划只读取清单，不编码：

  bash deploy/linux4090/deploy.sh rag --plan
  bash deploy/linux4090/deploy.sh rag --context-unit mechanism --mode hybrid --plan

切换配置应先停止服务，检查通过后再启动。例如切换到机制 BM25：

  bash deploy/linux4090/deploy.sh stop
  bash deploy/linux4090/deploy.sh rag --context-unit mechanism --mode bm25_only
  bash deploy/linux4090/deploy.sh start

首次启用论文神经检索，需要在服务器用包内编码器重新编码论文原文窗口：

  bash deploy/linux4090/deploy.sh stop
  bash deploy/linux4090/deploy.sh rag --context-unit file --mode hybrid
  bash deploy/linux4090/deploy.sh start

同一编码合同下，机制神经/混合模式复用这批原文窗口，不另行编码机制摘要。
这一显式命令使用本地 CPU，耗时随服务器而变；默认安装只为论文通道启用 BM25，
不会额外编码整套论文。Windows 论文向量不打入包内冒充 Linux 可用索引。
每次切换均核验来源及索引并实际检索；失败时原配置指针保留。成功后运行 check 查看
实际生效的模式。配置位置：.local/server-deployment/paper-rag-pointer.json。
全局索引位置：.local/server-deployment/rag-pointer.json。

论文材料通过现有来源筛选和上下文预算后，向上游规划提供参考。文件模式保留完整
原文，机制模式仅打包依赖检查通过的完整单元。论文来源提供解释材料；其检索结果
不承担目标协议的证明。冻结 benchmark 与家族排除策略继续由原运行流程执行。
文件 BM25 保持默认，是因为已有开发集对照没有显示混合模式稳定优于它；这不是
一般最优性结论。现有对照及配置说明见 docs/development/paper-mechanism-retrieval.md。

V7 仍接收 requirement_semantic_plan 和 semantic_action_plan。RAG 应辅助它们的上游
形成过程，不向 V7 输入临时添加未经训练约定的新字段。评估 LoRA 时固定同一组计划；
评估 RAG 时另设有/无检索的完整流程，并保留检索包和人工补充记录。编译器回退单独
计数。上述命令用于切换检索配置，完整的 GPU 对照实验需在目标机另行运行。

六、4090 的边界与验证范围

4090 的 24 GB 显存适合先部署本项目的 7B NF4 单请求推理；实际最长输入与生成预算需在
目标机验证，不能承诺任意并发或完整 16K 训练。历史修复训练记录峰值 26.47 GiB，
按原配置继续训练不能保证在单张 24 GB 卡上完成。本包不自动训练或修改训练配置。
当前基座版本已单独绑定，历史训练的完整基座 revision 未记录，不能承诺逐位复现旧成绩。
本机没有 NVIDIA GPU，交付前进行的源码、文件、打包和前端验证不替代目标服务器的
CUDA 推理实测。目标机安装脚本保留真实 CUDA、工具链和资源限制检查。

来源：
https://www.nvidia.com/en-gb/geforce/graphics-cards/40-series/rtx-4090/
https://pytorch.org/get-started/previous-versions/
https://huggingface.co/docs/peft/main/developer_guides/checkpoint
