# 当前 Lean 定理完整清单

日期：2026-09-05。按当前工作区 `formal/**/*.lean` 的具名 theorem/lemma 声明提取，不是按旧报告估算。

## 统计与证据口径

- 主工程非测试声明：126 条。
- 主工程具名测试定理：25 条。
- 实验模块声明：127 条，含 3 条 private 辅助定理。
- 总计：278 条；其中非测试声明合计 253 条。
- 不计入匿名 example、#check/#eval、定义/结构、自动生成的实例见证、Tamarin 协议引理、依赖库定理。
- main 表示被当前正式 Lean 项目组织使用，不表示所有条件前提已在生产系统完成实例化。
- experimental 不在既有发布 formal manifest 中，不自动解锁认证。
- 本轮只核对源码清单，未重跑全量 Lean 内核检查；不把声明数量表述为本轮重新验证通过数量。
- 源码扫描未匹配到 sorry/admit 或自定义 axiom 声明；这不能替代重新编译、依赖审计和性质定义审查。
- 工作区有未提交修改；HEAD `40542017b67da64916caa342f77213570c0f45e4` 不能独立代表实验文件。

## 为什么这不代表 278 项端到端安全保证

定理中包含实现引理、sound/complete/iff 配套结论、条件定理和具名测试。抽象变量重命名定理不能自动覆盖实际公式编译器；完整需求保真、Python 编译和攻击图→官方 Tamarin refinement 仍未完成。

## 一、主工程：126 条

### Adequacy（4 条）

主题：合同证书可靠性、需求盲判不足、未发射事件及空真。

范围与前提：证书可靠性依赖 evaluatorSound；后两项包含简化的事件列表执行模型。

1. [bounded_certificate_soundness](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Adequacy.lean:13)
2. [requirement_blind_gate_insufficiency](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Adequacy.lean:21)
3. [unproduced_event_absent](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Adequacy.lean:43)
4. [unproduced_action_vacuity](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Adequacy.lean:56)

### AttackCausality（25 条）

主题：依赖路径、保守反向切片、有限饱和、回滚前缀和摘要绑定。

范围与前提：真实依赖覆盖需要 edgeOverapproximation；直接片段对应不等于完整 Tamarin 攻击图；不是唯一根因证明。

5. [dependency_path_trans](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:19)
6. [dependency_path_mono](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:27)
7. [dependency_path_map](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:35)
8. [backward_slice_contains_sink](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:51)
9. [backward_slice_predecessor_closed](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:55)
10. [backward_slice_least_predecessor_closed](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:61)
11. [backward_slice_mono](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:73)
12. [actual_ancestors_subset_conservative_slice](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:79)
13. [direct_trace_edge_erases_to_static_dependency](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:188)
14. [direct_trace_path_erases_to_static_path](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:203)
15. [direct_fragment_actual_ancestor_is_in_static_slice](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:213)
16. [dependency_pathN_to_path](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:232)
17. [dependency_path_has_finite_depth](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:239)
18. [backward_slice_within_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:255)
19. [backward_slice_has_sufficient_finite_fuel](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:261)
20. [backward_slice_within_mono](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:267)
21. [strict_growth_run_length_bounded_by_final_measure](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:288)
22. [finite_backward_saturation_bound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:300)
23. [earliest_rollback_is_candidate](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:321)
24. [earliest_rollback_precedes_every_candidate](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:326)
25. [mapped_candidate_not_in_preserved_prefix](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:332)
26. [conservative_rollback_precedes_actual_cause](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:338)
27. [regenerate_suffix_preserves_prefix](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:355)
28. [regenerate_suffix_discards_mapped_candidate](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:361)
29. [digest_binding_sound_under_injectivity](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/AttackCausality.lean:370)

### Compilation（4 条）

主题：确定性输出、不可观察步骤、条件轨迹等价和条件端到端安全。

范围与前提：双向模拟、需求反映及性质编译可靠性是前提，未自动实例化为 Python→官方 Tamarin。

30. [canonical_input_byte_determinism](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Compilation.lean:3)
31. [tau_is_unobservable](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Compilation.lean:19)
32. [observable_trace_equivalence_of_two_simulations](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Compilation.lean:27)
33. [end_to_end_conditional_safety](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Compilation.lean:48)

### Core（11 条）

主题：类型与重命名、状态接口、访问权限及有序子序列。

范围与前提：AlphaRenaming 的抽象项/类型性质，不是实际 Property AST 量化变量重命名的证明。

34. [Term.rename_id](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Core.lean:56)
35. [Term.rename_comp](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Core.lean:59)
36. [Term.rename_inverse](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Core.lean:63)
37. [renameEnv_apply](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Core.lean:71)
38. [HasType.rename](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Core.lean:76)
39. [renameEnv_inverse](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Core.lean:86)
40. [alpha_typing_invariance](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Core.lean:92)
41. [state_interface_alpha_invariance](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Core.lean:123)
42. [owner_may_access](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Core.lean:137)
43. [explicit_state_access_safety](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Core.lean:140)
44. [ordered_subsequence_trans](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Core.lean:147)

### DirectOnline（6 条）

主题：直接构造边界的初始化、运行不变量与生成完成可靠性。

范围与前提：针对该具体形式演算，不自动覆盖生产 Python 状态机。

45. [directBoundaryStep_preserves](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/DirectOnline.lean:20)
46. [empty_partial_theory_invariant](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/DirectOnline.lean:35)
47. [direct_boundary_runs_preserve](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/DirectOnline.lean:52)
48. [direct_boundary_finish_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/DirectOnline.lean:58)
49. [direct_generated_finish_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/DirectOnline.lean:63)
50. [direct_boundary_beam_inherits_safety](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/DirectOnline.lean:70)

### Incremental（7 条）

主题：逐步不变量保持、完成检查、修复保持、字典序良基性。

范围与前提：stepPreserves、finishSound、单步修复保持等须由具体实现提供；良基性不证明实际修复每次严格下降。

51. [runs_preserve_invariant](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Incremental.lean:23)
52. [constrained_generation_finish_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Incremental.lean:34)
53. [semantic_beam_inherits_safety](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Incremental.lean:43)
54. [finish_from_batch_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Incremental.lean:59)
55. [finish_from_batch_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Incremental.lean:86)
56. [repair_invariant_preservation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Incremental.lean:103)
57. [strict_lex_repair_measure_well_founded](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Incremental.lean:123)

### ProtocolContract（6 条）

主题：合同覆盖检查、证据绑定和最终接受。

范围与前提：安全结论依赖 BoundVerifier.sound；抽象摘要不等于已证明 SHA-256 的具体密码安全。

58. [contractCoveredB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/ProtocolContract.lean:53)
59. [contractCoveredB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/ProtocolContract.lean:59)
60. [contractCoveredB_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/ProtocolContract.lean:66)
61. [action_witness_is_committed_action](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/ProtocolContract.lean:71)
62. [finalAcceptB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/ProtocolContract.lean:128)
63. [final_acceptance_cannot_coexist_with_stable_rejection](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/ProtocolContract.lean:148)

### Search（5 条）

主题：有界前缀容忍、安全剪枝、孔洞补全、有限 beam 不完备反例。

范围与前提：前缀定理依赖 progress/rank；剪枝依赖 safeDelete；不是 LLM 搜索完备性或成功率保证。

64. [bounded_prefix_tolerance_with_fuel](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Search.lean:16)
65. [bounded_prefix_tolerance](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Search.lean:61)
66. [safe_forward_pruning_preserves_solutions](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Search.lean:92)
67. [hole_completion_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Search.lean:110)
68. [finite_beam_incomplete_counterexample](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/Search.lean:120)

### TamarinConstruction（58 条）

主题：直接部分 Tamarin 演算中的静态检查反映、稳定错误、提交/封闭和 Finish。

范围与前提：限定于这里定义的直接构造演算；类型/事实/变量来源检查不等于密码协议安全。

69. [linearPremisesProducedB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:260)
70. [linearPremisesProducedB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:268)
71. [linearPremisesProducedB_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:276)
72. [uniformArityB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:355)
73. [uniformPersistenceB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:363)
74. [argumentAritiesMatchB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:371)
75. [positionsLegalB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:377)
76. [specialFactShapesLegalB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:383)
77. [variablesBoundB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:389)
78. [actionShapesLegalB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:397)
79. [freshVariablesHaveOriginB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:404)
80. [outputVariablesConstructibleB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:413)
81. [uniformArityB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:422)
82. [uniformPersistenceB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:432)
83. [argumentAritiesMatchB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:442)
84. [positionsLegalB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:449)
85. [specialFactShapesLegalB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:456)
86. [variablesBoundB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:463)
87. [actionShapesLegalB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:472)
88. [freshVariablesHaveOriginB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:479)
89. [outputVariablesConstructibleB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:492)
90. [staticGoodB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:502)
91. [staticGoodB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:521)
92. [staticGoodB_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:536)
93. [committed_fact_preserved](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:562)
94. [sealed_binder_membership_preserved](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:568)
95. [sealed_fact_membership_preserved](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:575)
96. [materialize_extends](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:583)
97. [verifyStableErrorCert_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:657)
98. [stable_error_certificate_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:662)
99. [rejection_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:763)
100. [no_false_rejection_prefix_tolerance](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:768)
101. [partial_invariant_implies_static_viable](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:773)
102. [rejection_sound_for_goal](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:778)
103. [no_false_rejection_for_goal](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:784)
104. [belongsToRuleB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:807)
105. [belongsToRuleB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:815)
106. [belongsToRuleB_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:823)
107. [commitAllowedB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:845)
108. [commitAllowedB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:854)
109. [commitAllowedB_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:862)
110. [commitRuleChecked_result](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:874)
111. [commitRuleChecked_allowed](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:882)
112. [commitRuleChecked_preserves_invariant](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:890)
113. [commitRuleChecked_seals_rule](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:896)
114. [commitRuleChecked_contains_fact](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:902)
115. [commitRuleChecked_contains_binder](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:909)
116. [commitRuleChecked_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:916)
117. [commit_rule_preserves_invariant](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:922)
118. [readyToFinishB_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:943)
119. [readyToFinishB_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:959)
120. [readyToFinishB_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:971)
121. [ready_state_is_not_rejected](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:975)
122. [finish_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:984)
123. [finishChecked_ready](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:992)
124. [finishChecked_result](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:1000)
125. [finishChecked_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:1008)
126. [finishChecked_complete](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstruction.lean:1014)

## 二、具名测试定理：25 条

### ProtocolContractTests（6 条）

主题：合同与绑定证据正负例的具名定理。

范围与前提：测试实例，不计作通用研究定理。

127. [covered_contract_checks](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/ProtocolContractTests.lean:60)
128. [uncovered_contract_fails](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/ProtocolContractTests.lean:64)
129. [final_accepts_matching_bound_evidence](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/ProtocolContractTests.lean:68)
130. [final_rejects_stale_evidence](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/ProtocolContractTests.lean:73)
131. [final_witness_has_all_acceptance_properties](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/ProtocolContractTests.lean:78)
132. [final_witness_cannot_be_stably_rejected](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/ProtocolContractTests.lean:83)

### TamarinConstructionTests（19 条）

主题：构造器正负例的具名定理。

范围与前提：测试实例，不计作通用研究定理。

133. [arity_conflict_certificate_checks](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:40)
134. [arity_conflict_state_has_no_static_completion](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:45)
135. [unsealed_unbound_variable_is_not_stable](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:74)
136. [sealed_unbound_variable_is_stable](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:79)
137. [executable_finish_check_accepts_good_state](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:117)
138. [executable_finish_returns_materialized_theory](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:121)
139. [executable_finish_rejects_arity_conflict](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:125)
140. [executable_finish_is_sound_for_witness](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:129)
141. [unsealed_missing_fresh_origin_is_not_stable](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:176)
142. [sealed_missing_fresh_origin_is_stable](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:181)
143. [sealed_missing_fresh_origin_has_no_static_completion](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:186)
144. [executable_finish_accepts_explicit_fresh_origin](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:192)
145. [ready_witness_cannot_be_rejected](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:196)
146. [unsealed_unconstructible_variable_is_not_stable](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:245)
147. [sealed_unconstructible_variable_is_stable](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:250)
148. [sealed_unconstructible_state_has_no_static_completion](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:255)
149. [explicit_premise_makes_output_constructible](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:261)
150. [malformed_special_fact_shape_is_stable](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:285)
151. [malformed_special_fact_has_no_static_completion](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/SylphTRFormal/TamarinConstructionTests.lean:290)

## 三、实验模块：127 条

### EventArgumentCorrespondence（3 条）

主题：编码参数等价、非注入 agreement 对应及弱见证关系。

范围与前提：具体观察列表上的非注入认证；不是当前 Property AST 注入认证编译器正确性。

152. [encoded_arguments_equal_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/EventArgumentCorrespondence.lean:45)
153. [encoded_agreement_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/EventArgumentCorrespondence.lean:63)
154. [agreement_implies_weak_witness](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/EventArgumentCorrespondence.lean:68)

### KeyRegistration（6 条）

主题：注册检查与限制等价、至多一次/可重复注册及出现唯一性。

范围与前提：有限注册序列与声明槽位，不是全协议密钥妥协/生命周期证明。

155. [accepts_iff_restriction](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/KeyRegistration.lean:20)
156. [empty_registration_allowed](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/KeyRegistration.lean:32)
157. [repeated_singleton_rejected](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/KeyRegistration.lean:35)
158. [repeatable_registration_allowed](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/KeyRegistration.lean:39)
159. [occurrence_unique](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/KeyRegistration.lean:43)
160. [accepts_iff_occurrence_uniqueness](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/KeyRegistration.lean:55)

### SignatureBlock（14 条）

主题：局部表达式/赋值/观察/验签编译对应、程序正反向执行和失败对应。

范围与前提：局部块语义，不是完整协议或原始 Tamarin MSR 模拟。

161. [decrypt_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:96)
162. [project_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:100)
163. [eval_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:104)
164. [encode_assign](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:202)
165. [encode_observe](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:209)
166. [encode_markVerified](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:213)
167. [encoded_equal_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:220)
168. [verify_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:223)
169. [step_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:227)
170. [run_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:261)
171. [source_execution_preserved](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:269)
172. [target_execution_reflected](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:275)
173. [run_failure_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:286)
174. [verifyBind_success_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureBlock.lean:292)

### SignatureCryptoTerms（8 条）

主题：消息编解码单射性、签名验签、匹配/错误密钥解密、嵌套区别。

范围与前提：有限构造子语法中的 ground-message 语义，不是计算密码安全。

175. [decode_encode](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureCryptoTerms.lean:71)
176. [encode_injective](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureCryptoTerms.lean:74)
177. [matching_signature_verifies](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureCryptoTerms.lean:79)
178. [different_key_does_not_verify](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureCryptoTerms.lean:83)
179. [different_message_does_not_verify](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureCryptoTerms.lean:89)
180. [matching_decryption_recovers](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureCryptoTerms.lean:95)
181. [different_key_does_not_decrypt](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureCryptoTerms.lean:99)
182. [encryption_signature_nesting_distinct](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureCryptoTerms.lean:105)

### SignatureHonestRouting（21 条）

主题：消息交接、队列与投递、复制重放、观察、显式推导及机器组合对应。

范围与前提：有限显式调度与推导动作；不是完整无界 Dolev–Yao 网络或一般攻击者闭包。

183. [route_value_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:40)
184. [reference_expression_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:53)
185. [route_pattern_from_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:65)
186. [route_pattern_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:81)
187. [packet_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:118)
188. [packet_input_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:133)
189. [route_input_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:147)
190. [packet_enter_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:183)
191. [handoff_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:194)
192. [transmit_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:204)
193. [removePacketAt_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:236)
194. [enqueue_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:267)
195. [deliver_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:294)
196. [replay_deliver_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:318)
197. [observe_packet_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:353)
198. [observe_route_packet_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:359)
199. [knowledge_lookup_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:375)
200. [deduce_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:436)
201. [knowledge_step_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:490)
202. [knowledge_closure_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:512)
203. [routed_machine_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureHonestRouting.lean:527)

### SignatureKnowledge（5 条）

主题：知识步骤与程序可靠性、隐藏原子保持、普通签名不恢复原子。

范围与前提：显式初始知识和密钥假设；签名不透明结果不等于密文保密性；含私有 program_sound。

204. [enabled_step_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureKnowledge.lean:69)
205. [program_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureKnowledge.lean:98)（private 辅助定理）
206. [accepted_program_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureKnowledge.lean:118)
207. [derivation_preserves_hidden_atom](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureKnowledge.lean:140)
208. [ordinary_signature_does_not_reveal_atom](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureKnowledge.lean:153)

### SignaturePairFields（4 条）

主题：解密后二元字段恢复、签名不能作为二元组、成功恢复的匹配像。

范围与前提：二元 tuple 与受支持的 checked-destructor 子集。

209. [encrypted_fields_recover](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignaturePairFields.lean:21)
210. [decrypted_signature_is_not_pair](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignaturePairFields.lean:26)
211. [successful_decryption_has_matching_image](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignaturePairFields.lean:30)
212. [successful_fields_have_matching_cipher_image](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignaturePairFields.lean:52)

### SignatureStateFrames（11 条）

主题：帧/池往返、单元编码、捕获与恢复、失败对应、两块帧传递。

范围与前提：类型化帧，不允许把任意外部提供的 Frame 当作可信验证证据。

213. [checked_frame_roundtrip](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateFrames.lean:67)
214. [checked_pool_roundtrip](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateFrames.lean:89)
215. [encodeCell_injective](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateFrames.lean:126)
216. [capture_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateFrames.lean:130)
217. [restore_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateFrames.lean:145)
218. [captureFrame_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateFrames.lean:157)
219. [restoreFrame_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateFrames.lean:163)
220. [capture_failure_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateFrames.lean:171)
221. [restore_failure_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateFrames.lean:176)
222. [unverified_capture_rejected](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateFrames.lean:182)
223. [two_blocks_frame_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateFrames.lean:189)

### SignatureStateMachine（14 条）

主题：帧选择、线性/持久加载、保存/新鲜值操作、机器执行和恢复对应。

范围与前提：显式资源池/策略下的类型化机器，不自动证明真实 Tamarin 调度、初态和新鲜性。

224. [selectFrame_map](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:38)
225. [selectFrame_length](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:51)
226. [load_linear_length](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:87)
227. [load_persistent_pool](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:105)
228. [load_preserves_bound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:123)
229. [save_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:176)
230. [load_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:183)
231. [fresh_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:197)
232. [step_machine_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:204)
233. [run_machine_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:227)
234. [resume_checked_pool_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:239)
235. [machine_failure_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:248)
236. [machine_target_reflected](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:255)
237. [enterRule_clears_verification](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMachine.lean:266)

### SignatureStateMatching（8 条）

主题：消息/单元/帧匹配编译对应和已绑定值保持。

范围与前提：受支持布局和匹配语义，不是任意攻击者替换的完整处理。

238. [bindMessage_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMatching.lean:39)
239. [bindCell_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMatching.lean:53)
240. [matchRestore_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMatching.lean:71)
241. [matchFrame_compilation](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMatching.lean:83)
242. [bindMessage_mismatch](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMatching.lean:90)
243. [bindCell_preserves_bound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMatching.lean:94)
244. [matchRestore_preserves_bound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMatching.lean:138)
245. [matchFrame_preserves_bound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/SignatureStateMatching.lean:161)

### TamarinSurfaceRuleExecution（6 条）

主题：项匹配长度、事实头部、前提选择、线性/持久消费、规则执行。

范围与前提：有限表层解释器；不是官方 Tamarin 完整规则语义。

246. [match_terms_length](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceRuleExecution.lean:118)
247. [match_fact_header_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceRuleExecution.lean:138)
248. [select_premise_length](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceRuleExecution.lean:154)
249. [select_premise_persistent_length](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceRuleExecution.lean:182)
250. [select_premise_linear_length](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceRuleExecution.lean:191)
251. [execute_rule_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceRuleExecution.lean:200)

### TamarinSurfaceScope（2 条）

主题：可用变量覆盖与作用域检查可靠性。

范围与前提：有限表层规则的作用域检查。

252. [containsAll_eq_true_iff](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceScope.lean:39)
253. [scope_check_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceScope.lean:47)

### TamarinSurfaceSignatureBridge（14 条）

主题：投影往返/单射、解密与验签、guard、规则/轨迹对应。

范围与前提：部分投影；多项对应共享表层匹配器/资源池。含两个私有形状辅助定理。

254. [checked_projection_roundtrip](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:74)
255. [checked_projection_injective](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:91)
256. [decrypted_target_shape](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:98)（private 辅助定理）
257. [checked_decryption_correspondence](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:114)
258. [verified_target_shape](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:157)（private 辅助定理）
259. [projected_signature_guard_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:172)
260. [projected_true_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:209)
261. [normalized_projected_equal_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:247)
262. [projected_guard_fact_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:277)
263. [execute_projected_rule_refinement](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:308)
264. [step_projected_trace_refinement](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:335)
265. [run_projected_trace_refinement](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:359)
266. [canonical_signature_projection](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:374)
267. [canonical_signature_guard_refinement](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSignatureBridge.lean:386)

### TamarinSurfaceStateBridge（2 条）

主题：验证标记与状态事实头部投影可靠性。

范围与前提：状态检查点/头部与具体标记，不是通用跨表示全轨迹 refinement。

268. [verified_marker_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceStateBridge.lean:35)
269. [project_state_header_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceStateBridge.lean:83)

### TamarinSurfaceSubstitution（1 条）

主题：规则实例化可靠性。

范围与前提：所定义表层项与替换片段。

270. [instantiate_rule_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceSubstitution.lean:76)

### TamarinSurfaceTrace（4 条）

主题：匹配密钥解密归一化、错误密钥停滞、带 guard 规则/轨迹执行。

范围与前提：有限表层密码归一化与执行规则。

271. [normalize_matching_decryption](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceTrace.lean:64)
272. [normalize_wrong_decryption_stuck](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceTrace.lean:73)
273. [execute_rule_with_guards_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceTrace.lean:148)
274. [run_trace_sound](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/TamarinSurfaceTrace.lean:161)

### VerifiedStateFlow（4 条）

主题：初态有效、步骤/运行保持验证来源、观察具有来源。

范围与前提：限定于该模型的验证标记来源；外部 JSON/实际状态事实需另行绑定。

275. [empty_valid](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/VerifiedStateFlow.lean:50)
276. [step_preserves_provenance](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/VerifiedStateFlow.lean:52)
277. [run_preserves_provenance](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/VerifiedStateFlow.lean:111)
278. [observations_have_origin](C:/Users/Leezx/Documents/ChatGPT/论文B/sylph-tr-paper-b/formal/experimental/VerifiedStateFlow.lean:122)

## 尚不能列为已完成的系统级证明

- 任意自然语言需求到 Requirement AST 的完整语义 refinement。
- 当前整个 Python 实现到 Lean 规范的执行对应。
- 实际 Property AST 编译器对所有合法变量名的无捕获、含义保持（本轮审查已发现反例）。
- 完整 IR 到官方 Tamarin 等式、攻击者和无界轨迹语义的双向对应。
- Python 攻击提取器对完整 Tamarin 实际依赖的覆盖。
- 任意协议算子组合的安全性与 LLM 搜索完备性。
- 不加观察范围限制的安全修复前后完整轨迹等价。
- 协议实现安全、标准合规或计算安全。

