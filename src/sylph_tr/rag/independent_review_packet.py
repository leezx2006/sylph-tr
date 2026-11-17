"""Bundle fixed primary excerpts with pending card and query review material.

The packet is a reviewer convenience only. It never grants knowledge admission,
creates gold labels, or authenticates a human reviewer's identity.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.development_query_dossier import build_development_query_dossier
from sylph_tr.rag.knowledge_claim_review import claim_review_template
from sylph_tr.rag.source_ledger import validate_card_source_bindings


SCHEMA = "sylph-tr.rag-independent-review-packet/1.0"


def _read_pinned(root: Path, relative: object, expected_sha256: object) -> bytes:
    if not isinstance(relative, str) or not relative or Path(relative).is_absolute():
        raise ValueError("source file path must be repository-relative")
    path = (root / relative).resolve()
    if not path.is_relative_to(root) or not path.is_file():
        raise ValueError("source file path is missing or leaves repository root")
    content = path.read_bytes()
    if hashlib.sha256(content).hexdigest() != expected_sha256:
        raise ValueError("source file hash differs from fixed ledger")
    return content


def _source_passages(ledger: Mapping[str, Any], root: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen_sources: set[str] = set()
    seen_passages: set[str] = set()
    for source in ledger.get("sources", []):
        source_id = source.get("source_id")
        if not isinstance(source_id, str) or not source_id or source_id in seen_sources:
            raise ValueError("source identity is missing or duplicated")
        seen_sources.add(source_id)
        _read_pinned(root, source.get("raw_path"), source.get("raw_sha256"))
        text = _read_pinned(root, source.get("extracted_path"),
                            source.get("extracted_sha256")).decode("utf-8")
        passages = source.get("passages")
        if not isinstance(passages, list) or not passages:
            raise ValueError("source has no reviewable passages")
        for passage in passages:
            passage_id = passage.get("passage_id")
            start, end = passage.get("start"), passage.get("end")
            if (not isinstance(passage_id, str) or not passage_id
                    or passage_id in seen_passages or type(start) is not int
                    or type(end) is not int or start < 0 or end <= start
                    or end > len(text)):
                raise ValueError("source passage identity or span is invalid")
            seen_passages.add(passage_id)
            excerpt = text[start:end]
            if hashlib.sha256(excerpt.encode("utf-8")).hexdigest() != passage.get("text_sha256"):
                raise ValueError("source passage differs from fixed excerpt")
            rows.append({"source_id": source_id, "source_url": source["url"],
                         "source_revision": source["revision"],
                         "source_license": source["license"],
                         "source_redistribution": source["redistribution"],
                         "extracted_path": source["extracted_path"],
                         "passage_id": passage_id, "locator": passage["locator"],
                         "start": start, "end": end,
                         "text_sha256": passage["text_sha256"], "text": excerpt})
    if not rows:
        raise ValueError("review packet needs fixed source passages")
    return rows


def build_review_packet(*, catalog: Mapping[str, Any], ledger: Mapping[str, Any],
                        claim_proposals: Mapping[str, Any], queries: Mapping[str, Any],
                        query_dossier: Mapping[str, Any],
                        repository_root: Path) -> dict[str, Any]:
    """Join only pending machine suggestions to byte-checked primary evidence."""
    if (catalog.get("schema_version") != "sylph-tr.rag-development-catalog/1.0"
            or catalog.get("status") != "analyst_development_pending_independent_review"
            or catalog.get("runtime_admission_granted") is not False):
        raise ValueError("review packet requires a pending development catalog")
    if (ledger.get("schema_version") != "sylph-tr.rag-source-ledger/1.0"
            or catalog.get("source_ledger_sha256") != canonical_sha256(ledger)):
        raise ValueError("review packet source ledger differs from catalog binding")
    root = Path(repository_root).resolve()
    passages = _source_passages(ledger, root)
    documents = catalog.get("documents")
    if (not isinstance(documents, list) or not documents
            or not validate_card_source_bindings(documents, dict(ledger))["ok"]):
        raise ValueError("review packet card source bindings are invalid")
    passage_ids = {row["passage_id"] for row in passages}
    catalog_sha = canonical_sha256(catalog)
    if (claim_proposals.get("schema_version") != "sylph-tr.rag-machine-claim-proposals/1.0"
            or claim_proposals.get("authority") !=
               "machine_suggestion_only_not_independent_review_or_release"
            or claim_proposals.get("catalog_sha256") != catalog_sha
            or not isinstance(claim_proposals.get("proposals"), list)):
        raise ValueError("claim proposal set differs from pending catalog")
    proposals: dict[tuple[str, str], Mapping[str, Any]] = {}
    for row in claim_proposals["proposals"]:
        key = (row.get("document_id"), row.get("claim_id"))
        if (key in proposals or row.get("review_decision") != "unassessed"
                or not isinstance(row.get("machine_assessment"), str)
                or not isinstance(row.get("reason"), str)):
            raise ValueError("claim proposal is duplicate or claims a review decision")
        proposals[key] = row

    cards = []
    expected_claim_keys: set[tuple[str, str]] = set()
    for card in documents:
        template = claim_review_template(card)
        bound_passages = card["knowledge"]["provenance"]["source_passage_ids"]
        if not set(bound_passages) <= passage_ids:
            raise ValueError("card references an unknown source passage")
        claims = []
        for blank in template["claims"]:
            key = (card["document_id"], blank["claim_id"])
            proposal = proposals.get(key)
            cited = proposal.get("candidate_passage_ids") if proposal else None
            if (proposal is None or proposal.get("field_path") != blank["field_path"]
                    or proposal.get("text") != blank["text"]
                    or not isinstance(cited, list) or len(cited) != len(set(cited))
                    or not set(cited) <= set(bound_passages)):
                raise ValueError("claim proposal differs from the current card or sources")
            expected_claim_keys.add(key)
            claims.append({"claim_id": blank["claim_id"],
                           "field_path": blank["field_path"], "text": blank["text"],
                           "machine_assessment": proposal["machine_assessment"],
                           "machine_reason": proposal["reason"],
                           "candidate_passage_ids": cited,
                           "review_template": blank})
        cards.append({"document_id": card["document_id"],
                      "reviewable_content_sha256": template["reviewable_content_sha256"],
                      "family_id": card["family_id"],
                      "modules": card.get("development_module_mapping", []),
                      "operator_ids": card["knowledge"].get("operator_ids", []),
                      "source_passage_ids": bound_passages,
                      "card": card, "claims": claims,
                      "claim_review_template": template,
                      "review_status": "pending_independent_review"})
    if set(proposals) != expected_claim_keys:
        raise ValueError("claim proposal set omits or adds a card claim")

    try:
        regenerated = build_development_query_dossier(queries, catalog, ledger)
    except ValueError as exc:
        raise ValueError(f"query dossier has an invalid pending proposal: {exc}") from exc
    if query_dossier != regenerated:
        raise ValueError("query dossier differs from current source-bound queries")
    query_rows = []
    for row, suggested in zip(queries["queries"], query_dossier["queries"]):
        query_rows.append({"query_id": row["query_id"], "module": row["module"],
                           "text": row["text"], "query_sha256": suggested["query_sha256"],
                           "source_passage_id": row["source_passage_id"],
                           "proposed_answer_in_corpus": suggested["proposed_answer_in_corpus"],
                           "proposed_evidence_document_ids": row["expected_evidence_document_ids"],
                           "machine_reason": suggested["proposed_reason"],
                           "label_status": row["label_status"],
                           "review_template": {"query_id": row["query_id"],
                                               "query_sha256": suggested["query_sha256"],
                                               "reviewer_id": "", "answer_in_corpus": None,
                                               "relevant_document_ids": [],
                                               "applicable_document_ids": [],
                                               "review_notes": ""}})
    return {"schema_version": SCHEMA,
            "authority": "review_material_only_not_gold_or_release",
            "status": "pending_independent_review",
            "catalog_sha256": catalog_sha,
            "source_ledger_sha256": canonical_sha256(ledger),
            "claim_proposals_sha256": canonical_sha256(claim_proposals),
            "query_file_sha256": canonical_sha256(queries),
            "query_dossier_sha256": canonical_sha256(query_dossier),
            "counts": {"sources": len(ledger["sources"]), "passages": len(passages),
                       "cards": len(cards), "claims": len(expected_claim_keys),
                       "queries": len(query_rows)},
            "passages": passages, "cards": cards, "queries": query_rows}


def _fenced(text: str) -> str:
    longest = max((len(run) for run in re.findall(r"`+", text)), default=0)
    fence = "`" * max(3, longest + 1)
    return f"{fence}text\n{text}{'' if text.endswith(chr(10)) else chr(10)}{fence}"


def _table_cell(value: object) -> str:
    return str(value).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def render_card_review_markdown(card_row: Mapping[str, Any],
                                passages: Mapping[str, Mapping[str, Any]]) -> str:
    """Make one card's exact excerpts and pending decisions easy to inspect."""
    lines = [f"# {card_row['document_id']}", "",
             "状态：**待独立审核**；本页的机器建议没有发布权限。", "",
             f"- 卡片审核绑定 SHA-256：`{card_row['reviewable_content_sha256']}`",
             f"- 协议族：`{card_row['family_id']}`",
             f"- 六模块候选：{', '.join(card_row['modules']) or '无'}",
             f"- 宿主算子候选：{', '.join(card_row['operator_ids']) or '仅解释，禁止可执行准入'}",
             f"- 语义意图：{card_row['card']['semantic_intent']}", "",
             "## 固定来源原文", ""]
    for passage_id in card_row["source_passage_ids"]:
        source = passages[passage_id]
        lines.extend([f"### {passage_id}", "",
                      f"来源：{source['source_url']}（{source['source_revision']}）；"
                      f"{source['locator']}；许可：{source['source_license']}", "",
                      f"原文摘要：`{source['text_sha256']}`", "",
                      _fenced(source["text"]), ""])
    lines.extend(["## 逐条主张", "",
                  "审核人应核对原文、前提、适用任务和宿主能力；"
                  "在正式审核 JSON 中逐条填写结论、证据类型、来源与理由。", "",
                  "| 字段 | 主张 | 机器建议 | 候选片段 | 独立结论 |",
                  "|---|---|---|---|---|"])
    for claim in card_row["claims"]:
        lines.append("| " + " | ".join((
            f"`{_table_cell(claim['field_path'])}`<br>`{claim['claim_id']}`",
            _table_cell(claim["text"]),
            _table_cell(claim["machine_assessment"]),
            ", ".join(f"`{_table_cell(item)}`" for item in claim["candidate_passage_ids"]),
            "待独立裁决",
        )) + " |")
    lines.extend(["", "本页不能代替 `review-packet.json` 中的空白"
                  " `claim_review_template`，更不能仅凭机器建议把状态改为 accepted。", ""])
    return "\n".join(lines)


def render_source_review_markdown(packet: Mapping[str, Any]) -> str:
    lines = ["# 固定来源片段", "",
             "以下片段按来源登记的字符跨度从已核验提取文本复制；"
             "公式、否定词和许可仍须由独立人员核对原始来源。", ""]
    for source in packet["passages"]:
        lines.extend([f"## {source['passage_id']}", "",
                      f"来源：{source['source_url']}（{source['source_revision']}）；"
                      f"{source['locator']}；许可：{source['source_license']}", "",
                      f"提取文本：`{source['extracted_path']}`；"
                      f"字符跨度：`{source['start']}:{source['end']}`；"
                      f"片段 SHA-256：`{source['text_sha256']}`", "",
                      _fenced(source["text"]), ""])
    return "\n".join(lines)


def render_query_review_markdown(packet: Mapping[str, Any]) -> str:
    lines = ["# 检索查询独立标注工作页", "",
             "**机器建议不是 gold。** 应先核对原始来源与当前卡库，"
             "再判断有无答案、相关卡、适用卡和无答案处理。"
             "本页不能充当正式评测标签文件。", ""]
    current_module = None
    for query in packet["queries"]:
        if query["module"] != current_module:
            current_module = query["module"]
            lines.extend([f"## {current_module}", ""])
        suggestion = "有答案" if query["proposed_answer_in_corpus"] else "无答案"
        lines.extend([f"### {query['query_id']}", "",
                      f"> {query['text']}", "",
                      f"- 固定来源片段：`{query['source_passage_id']}`；"
                      f"查询 SHA-256：`{query['query_sha256']}`",
                      f"- 机器建议：{suggestion}；候选卡："
                      f"{', '.join(query['proposed_evidence_document_ids']) or '无'}",
                      f"- 机器理由：{query['machine_reason'] or '未给出'}",
                      "- 独立判断：待填（有无答案、相关卡、适用卡、理由及审核人）", ""])
    return "\n".join(lines)


def build_source_rights_review_template(ledger: Mapping[str, Any]) -> dict[str, Any]:
    """Copy a verified ledger into undecided rows for the existing rights gate.

    Registry license strings are claims to review, not legal determinations.
    The exporter verifies the ledger and its source bytes before calling this.
    """
    return {
        "schema_version": "sylph-tr.rag-source-rights-review/1.0",
        "source_ledger_sha256": canonical_sha256(ledger),
        "use_scope": "local_sylph_tr_rag_runtime",
        "author_id": "",
        "reviewer_id": "",
        "sources": [
            {"source_id": source["source_id"], "raw_sha256": source["raw_sha256"],
             "license": source["license"], "redistribution": source["redistribution"],
             "decision": "unassessed", "basis_url": source["url"],
             "notice_locator": "", "review_notes": ""}
            for source in ledger["sources"]
        ],
    }


def render_review_readme(packet: Mapping[str, Any], *,
                         include_source_rights_template: bool = False) -> str:
    counts = packet["counts"]
    lines = ["# Sylph-TR 候选知识独立审阅包", "",
             "**状态：仅供独立审阅，未形成正式知识发布或 gold。**"
             "机器建议和空白模板均不能替代真实审阅结论。", "",
             f"固定范围：{counts['sources']} 份来源、{counts['passages']} 个原文片段、"
             f"{counts['cards']} 张待审卡、{counts['claims']} 条主张、"
             f"{counts['queries']} 条待标注查询。", "",
             f"- 卡片目录摘要：`{packet['catalog_sha256']}`",
             f"- 来源登记摘要：`{packet['source_ledger_sha256']}`",
             f"- 逐主张机器建议摘要：`{packet['claim_proposals_sha256']}`",
             f"- 查询文件摘要：`{packet['query_file_sha256']}`",
             f"- 查询证据包摘要：`{packet['query_dossier_sha256']}`", ""]
    if include_source_rights_template:
        lines.extend([
            "## 来源使用权审核", "",
            "[来源使用权空白审核表](source-rights-review-template.json) 覆盖本包全部来源，"
            "沿用正式发布入口的 `sylph-tr.rag-source-rights-review/1.0` 合同。"
            "当前全部为 `unassessed`，作者和审核人身份、通知位置、裁决理由均待填写。", "",
            "许可与再分发字段仅复制来源登记的声明，不能视为审核结论。"
            "须核对固定版本的实际许可通知，并记录 `basis_url`、`notice_locator` 和 `review_notes`。"
            "由真实作者与独立审核人填写身份；只有实际审核通过才填写 `accepted_for_local_runtime`。"
            "仍不明确或未通过的来源保持未准入，不得为通过验证而编造身份或裁决。", "",
            "使用范围固定为 `local_sylph_tr_rag_runtime`；本表不代替内容、主张、分类或评测审核。"
            "若来源登记有误，先修订登记并更新依赖材料，再重新导出本包；不能仅改表中副本。"
            "将填写结果保存为新文件，保留本包原始模板及 manifest。", "",
        ])
    lines.extend([
             "## 审阅顺序", "",
             "1. 先看 [固定来源片段](source-passages.md)，并核对原始 RFC/手册的公式、否定词、范围和许可。",
             "2. 按下表逐卡核对语义、宿主算子、前提、反例及每条主张；"
             "正式逐主张填写应依据 `review-packet.json` 中的 `claim_review_template`。",
             "3. 在 [查询工作页](queries.md) 逐条独立判定有无答案、相关性和适用性；"
             "先冻结开发/确认/OOD 切分和阈值，不能把机器提议标签改名为 gold。",
             "4. 修改卡片、来源或查询后须重新生成本包并复核摘要；"
             "只有另行形成真实审核记录、正式 release 和宿主独立 pin 后才能进入正式运行。", "",
             "## 待审卡索引", "",
             "| 卡片 | 模块候选 | 宿主算子候选 | 主张数 | 原文片段数 |",
             "|---|---|---|---:|---:|"])
    for index, card in enumerate(packet["cards"], 1):
        lines.append("| " + " | ".join((
            f"[{_table_cell(card['document_id'])}](cards/card-{index:04d}.md)",
            ", ".join(card["modules"]), ", ".join(card["operator_ids"]) or "仅解释",
            str(len(card["claims"])), str(len(card["source_passage_ids"])),
        )) + " |")
    lines.append("")
    return "\n".join(lines)
