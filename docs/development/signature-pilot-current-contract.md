签名搜索 pilot 的当前输入版本
============================

`build_signature_operator_pilot_cases()` 当前返回 `2.0-explicit-semantics-20261016`：五个正例与五个负例均显式选择 active Dolev-Yao、无密钥泄露和 repeatable 密钥初始化。缺 signing key 的负例现在在环境校验阶段拒绝，诊断为 `search.invalid_requirement_environment`。这是新版本公共输入，不是对历史冻结结果的重解释。

工具 `run_signature_operator_search_pilot.py` 默认写到新版本目录 `artifacts/signature-operator-search-pilot-20261016-v2/full10`，拒绝覆盖非空目录，并记录所选输入的 `public-cases.json`、`case_set_version` 和 `selected_cases_sha256`。旧版本结果、原配置文件和历史分母未改；新结果不能并入旧版本分母。

当前离线回归只验证结构化输入、有限搜索、状态产生/消费和独立有限构造审核。`proof_authority=none`、`natural_language_reviewed=false` 仍是明确边界。状态调度已补齐 verifier 的线性 continuation 时，有限保真审核可以通过，但不构成 Tamarin 安全证明、自然语言保真或 trace refinement。

本轮没有运行此真实证明入口。后续执行前必须先完成严格证明资源预检、用户预算确认及独立保真信任配置；WSL1 内存限制不支持和 typed-key/refinement 阻断仍须保留。
