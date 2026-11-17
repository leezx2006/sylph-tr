# CrypFormBench 官方快照审计

快照固定在 `b5540654533dbb7a491ece75e50c8da67defc604`（tree `fc8ebe3be358f141f105680fe287efb82695bc92`），共 511 个文件、276,420,412 字节。

## 可复现性结论

- 可独立重算：仓库中 `calculated_results` 对应的论文评分公式。
- 不可按仓库 README 端到端重放：文档引用的 `datasets/tasks.yaml` 和 `datasets/prompts/` 不存在。
- 不可把发布的七个 adapter 当作真实验证：adapter 返回固定占位结果，生成器和聚合器也含占位逻辑。
- 本项目另行提供真实 Tamarin 回放，并把输出与官方统计分开保存。

## 数据规模检查

共有 43 个 JSON 文件名含 `_100`，其中实际恰为 100 条的有 0 个；43 个不一致。

| 文件 | 实际条数 |
|---|---:|
| `datasets/completion/cv_com_datasets_data_eng_100.json` | 45 |
| `datasets/completion/ec_com_datasets_data_eng_100.json` | 62 |
| `datasets/completion/hlpsl_com_datasets_data_eng_100.json` | 43 |
| `datasets/completion/maude_com_datasets_data_eng_100.json` | 33 |
| `datasets/completion/pv_com_datasets_data_eng_100.json` | 49 |
| `datasets/completion/spdl_com_datasets_data_eng_100.json` | 49 |
| `datasets/completion/spthy_com_datasets_data_eng_100.json` | 51 |
| `datasets/correction/cv_corr_error_datasets_data_eng_100.json` | 12 |
| `datasets/correction/cv_corr_false_datasets_data_eng_100.json` | 11 |
| `datasets/correction/ec_corr_error_datasets_data_eng_100.json` | 12 |
| `datasets/correction/ec_corr_false_datasets_data_eng_100.json` | 9 |
| `datasets/correction/hlpsl_corr_error_datasets_data_eng_100.json` | 11 |
| `datasets/correction/hlpsl_corr_false_datasets_data_eng_100.json` | 10 |
| `datasets/correction/maude_corr_error_datasets_data_eng_100.json` | 9 |
| `datasets/correction/maude_corr_false_datasets_data_eng_100.json` | 10 |
| `datasets/correction/pv_corr_error_datasets_data_eng_100.json` | 10 |
| `datasets/correction/pv_corr_false_datasets_data_eng_100.json` | 11 |
| `datasets/correction/spdl_corr_error_datasets_data_eng_100.json` | 11 |
| `datasets/correction/spdl_corr_false_datasets_data_eng_100.json` | 12 |
| `datasets/correction/spthy_corr_error_datasets_data_eng_100.json` | 10 |
| `datasets/correction/spthy_corr_false_datasets_data_eng_100.json` | 10 |
| `datasets/generation/cv_datasets_data_eng_100.json` | 53 |
| `datasets/generation/cv_datasets_logic_map_100.json` | 51 |
| `datasets/generation/ec_datasets_data_eng_100.json` | 63 |
| `datasets/generation/ec_datasets_logic_map_100.json` | 59 |
| `datasets/generation/hlpsl_datasets_data_eng_100.json` | 49 |
| `datasets/generation/hlpsl_datasets_logic_map_100.json` | 50 |
| `datasets/generation/maude_datasets_data_eng_100.json` | 51 |
| `datasets/generation/maude_datasets_logic_map_100.json` | 52 |
| `datasets/generation/pv_datasets_data_eng_100.json` | 50 |
| `datasets/generation/pv_datasets_logic_map_100.json` | 45 |
| `datasets/generation/spdl_datasets_data_eng_100.json` | 49 |
| `datasets/generation/spdl_datasets_logic_map_100.json` | 50 |
| `datasets/generation/spthy_datasets_data_eng_100.json` | 51 |
| `datasets/generation/spthy_datasets_logic_map_100.json` | 48 |
| `datasets/interpretation/cv_inters_datasets_data_eng_100.json` | 10 |
| `datasets/interpretation/ec_inters_datasets_data_eng_100.json` | 13 |
| `datasets/interpretation/hlpsl_inters_datasets_data_eng_100.json` | 10 |
| `datasets/interpretation/maude_inters_datasets_data_eng_100.json` | 11 |
| `datasets/interpretation/pv_inters_datasets_data_eng_100.json` | 12 |
| `datasets/interpretation/spdl_inters_datasets_data_eng_100.json` | 10 |
| `datasets/interpretation/spthy_inters_datasets_data_eng_100.json` | 11 |
| `datasets/transformation/trans_datasets_data_eng_100.json` | 45 |
