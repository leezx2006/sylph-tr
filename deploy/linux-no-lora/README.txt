Sylph-TR Ubuntu 无 LoRA 部署包
=============================

本包包含当前工作区源码（包括未提交改动）、完整 Web/API、自然语言需求审核和受控修复、
编译与独立检查代码、RAG 数据及其已有编码器、论文检索集合、Linux Lean/Tamarin/Maude
安装包。LoRA 基座、Adapter、LoRA 历史训练／评测数据不包含；代码接口保留并明确禁用。
候选生成默认使用现有编译器通道。没有配置或授权真实上游模型时，解译调用不会凭空就绪。

一、目标环境
Ubuntu 22.04 或 24.04，x86_64；建议至少 32 GB RAM、40 GB 可用磁盘、4 CPU 核。
需要 sudo/root、SSH，以及访问 Ubuntu 软件源、PyPI、Node.js/npm 的网络。
22.04 若无 Python 3.12，会通过固定 uv 0.9.5 在本部署目录安装 3.12.12，
不替换系统 Python。uv 的受管 Python 来自 python-build-standalone：
https://docs.astral.sh/uv/guides/install-python/
https://github.com/astral-sh/uv/releases/tag/0.9.5

这是可安装部署包，不是包含所有 pip/npm 依赖的完全离线镜像。
已有 GPU 可保留给另行部署的 LoRA。当前非 LoRA 路径的证明及 RAG 使用 CPU，
不安装 torch，不要求 CUDA/BF16，不修改驱动，也不进行训练或模型推理。
所有真实目标机安装和运行结论以目标机日志为准。

二、上传并安装
上传 .tar.gz 和同名 .sha256 文件到服务器的新目录，勿覆盖正在运行的旧部署。
将下列文件名替换为交付包实际名称：

  sha256sum --check sylph-tr-no-lora-20261021.tar.gz.sha256
  tar -xzf sylph-tr-no-lora-20261021.tar.gz
  cd sylph-tr-no-lora-20261021
  bash deploy/linux-no-lora/deploy.sh

第一次会校验包、安装依赖和原生证明工具、编译 Lean 和 Node 前端，并用包内编码器
重新构建 Linux RAG 索引。原 Windows 索引保持不变，不通过修改哈希伪造跨平台兼容。
重建约 3.4 万份源文档所需时间由目标 CPU 决定，安装日志会显示进度。
论文通道默认文件 BM25，不额外自动重建论文神经索引。
安装失败会停止；处理日志中的问题后可重跑，同一服务器上的密钥与配置保留。
资源及软件源不满足时不会以假检查或旧成绩继续启动。

三、在自己的电脑访问
安装结束后，在自己的电脑建立 SSH 隧道（按实际地址和端口填写）：

  ssh -N -L 3000:127.0.0.1:3000 用户名@服务器地址 -p SSH端口

浏览器打开 http://127.0.0.1:3000。当前前端已取消浏览器登录。
后端令牌在目标机首次配置时新建，仅由前端服务端使用，不打入包或下发浏览器。
本入口只监听 127.0.0.1；不能直接改成 0.0.0.0 暴露无登录控制台。
若需要多人公网服务，应另行配置受信身份网关，而不是关闭现有访问检查。

四、配置上游
在服务器编辑 .local/server-deployment/provider.env，填写自己的 DEEPSEEK_API_KEY。
原电脑的 API 密钥、浏览器资料、数据库任务、授权令牌和人工确认没有打包。
不要在聊天、命令行参数或共享日志中填写密钥。随后：

  bash deploy/linux-no-lora/deploy.sh stop
  bash deploy/linux-no-lora/deploy.sh start

安装、start 和 check 不调用付费模型。通过界面发起的真实任务仍受原来的授权、
调用预算、需求确认、独立保真与严格验收机制控制。
宿主任务注册／独立保真信任公钥按实际部署者配置，脚本不伪造这些资格。
当前 profile 固定 LoRA disabled；已有 LoRA 服务器请保持独立，不复制进本包。

五、管理与检查

  bash deploy/linux-no-lora/deploy.sh status
  bash deploy/linux-no-lora/deploy.sh check
  bash deploy/linux-no-lora/deploy.sh stop
  bash deploy/linux-no-lora/deploy.sh start
  bash deploy/linux-no-lora/deploy.sh verify
  bash deploy/linux-no-lora/deploy.sh rag-plan

check 检查 RAG、论文检索、证明进程的资源限制及真实 API 健康状态；
不会发起 Tamarin 协议实验，不会推理或自动授予安全证明。
start 会经过实际前端代理请求 API 健康接口，不能仅因静态首页能打开就宣称就绪。
日志：.local/server-deployment/logs/ 下的 install-*.log、api.log、web.log。
没有注册系统开机自启；主机重启后执行 start。
改变默认前端端口：start --port 3001，同时将 SSH 转发两端端口一致改为3001。

六、附带的18协议材料
handoff/18-protocols-review-only.zip 是人工辅助修正的待审材料。
目前合格 V7 双计划仍为0/18，没有动作计划，不能当作可直接运行的实验输入。
它不会被部署器导入、确认或送入模型。原始输出、修改依据、剩余阻断在该包内部。

七、版本和证据
BUNDLE-MANIFEST.json 记录所有交付文件字节哈希；release-snapshot.json 绑定源码快照。
哈希仅保证文件身份，不是自然语言保真、协议安全或历史确认权限。
旧冻结草案／旧审核结果不会因部署复制或重算哈希自动获得当前资格。
当前主机没有NVIDIA GPU，本地测试不能替代目标服务器安装、CUDA或推理实测。
此次不改变需求合同、攻击者、目标和严格验收边界。
