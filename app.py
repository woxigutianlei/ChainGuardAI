import json
import re
import sqlite3
from datetime import datetime

import pandas as pd
import streamlit as st


st.set_page_config(
    page_title="链知卫士 ChainGuard AI",
    page_icon="🛡️",
    layout="wide",
)

DB_PATH = "chain_guard_history.db"

st.title("🛡️ 链知卫士 ChainGuard AI")
st.caption("智能合约安全分析与辅助学习系统")


# -------------------- SQLite 检测历史记录 --------------------
def get_connection():
    return sqlite3.connect(DB_PATH, check_same_thread=False)


def init_database():
    with get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_time TEXT NOT NULL,
                contract_code TEXT NOT NULL,
                risk_count INTEGER NOT NULL,
                result_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def save_history(contract_code, findings):
    result_df = pd.DataFrame(
        findings,
        columns=["风险类型", "风险等级", "代码位置", "风险说明", "修复建议"],
    )
    result_json = result_df.to_json(orient="records", force_ascii=False)
    with get_connection() as conn:
        conn.execute(
            """
            INSERT INTO scan_history
            (scan_time, contract_code, risk_count, result_json)
            VALUES (?, ?, ?, ?)
            """,
            (
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                contract_code,
                len(findings),
                result_json,
            ),
        )
        conn.commit()


def load_history():
    with get_connection() as conn:
        return pd.read_sql_query(
            """
            SELECT id, scan_time, risk_count
            FROM scan_history
            ORDER BY id DESC
            """,
            conn,
        )


def load_history_detail(record_id):
    with get_connection() as conn:
        return conn.execute(
            """
            SELECT id, scan_time, contract_code, risk_count, result_json
            FROM scan_history
            WHERE id = ?
            """,
            (record_id,),
        ).fetchone()


def delete_history(record_id):
    with get_connection() as conn:
        conn.execute("DELETE FROM scan_history WHERE id = ?", (record_id,))
        conn.commit()


def delete_all_history():
    with get_connection() as conn:
        conn.execute("DELETE FROM scan_history")
        conn.commit()


init_database()


# -------------------- 安全检测规则 --------------------
def add_finding(findings, risk_type, level, line_no, description, suggestion):
    findings.append(
        {
            "风险类型": risk_type,
            "风险等级": level,
            "代码位置": f"第 {line_no} 行",
            "风险说明": description,
            "修复建议": suggestion,
        }
    )


def has_solidity_pragma(source):
    cleaned = source.lstrip("\ufeff")
    cleaned = re.sub(r"/\*.*?\*/", "", cleaned, flags=re.S)
    cleaned = re.sub(r"//.*", "", cleaned)
    return re.search(
        r"(?m)^\s*pragma\s+solidity\s+[^;]+;",
        cleaned,
    ) is not None


def analyze_contract(source):
    findings = []
    lines = source.splitlines()

    # 1. tx.origin 身份验证风险
    for i, line in enumerate(lines, start=1):
        if "tx.origin" in line:
            add_finding(
                findings,
                "tx.origin 验证",
                "中",
                i,
                "检测到 tx.origin。若将其用于身份或权限验证，可能受到钓鱼式调用链影响。",
                "优先使用 msg.sender，并结合访问控制修饰符；同时检查完整调用链。",
            )

    # 2. 低级 call 返回值处理
    for i, line in enumerate(lines, start=1):
        if re.search(r"\.call\s*(\{|\()", line):
            context = "\n".join(lines[max(0, i - 3): min(len(lines), i + 2)])
            captures_result = bool(
                re.search(r"\(\s*bool\s+\w+", context)
                or re.search(r"\b(bool\s+\w+)\s*=", context)
                or re.search(r"\brequire\s*\(\s*\w+\s*(,|\))", context)
                or re.search(r"\bassert\s*\(\s*\w+\s*\)", context)
            )
            add_finding(
                findings,
                "低级 call",
                "低" if captures_result else "中",
                i,
                (
                    "检测到低级 call，附近代码似乎处理了调用返回值，但仍需人工确认错误处理是否完整。"
                    if captures_result
                    else "检测到低级 call，附近未识别到对调用返回值的明显处理。"
                ),
                "检查 success 返回值；失败时应有明确处理，并核对转账权限、金额和调用上下文。",
            )

    # 3. delegatecall
    for i, line in enumerate(lines, start=1):
        if "delegatecall" in line:
            add_finding(
                findings,
                "delegatecall",
                "高",
                i,
                "检测到 delegatecall。目标代码会在当前合约上下文中执行，可能影响存储状态和权限边界。",
                "严格限制目标地址和调用权限，审查升级流程、存储布局及目标合约可信度。",
            )

    # 4. 重入风险启发式检查
    function_start = None
    function_lines = []
    brace_depth = 0
    in_function = False

    for i, line in enumerate(lines, start=1):
        if re.search(r"\bfunction\s+\w+", line):
            function_start = i
            function_lines = [line]
            brace_depth = line.count("{") - line.count("}")
            in_function = True
            if brace_depth <= 0:
                in_function = False
        elif in_function:
            function_lines.append(line)
            brace_depth += line.count("{") - line.count("}")
            if brace_depth <= 0:
                function_text = "\n".join(function_lines)
                has_external_call = bool(
                    re.search(r"\.call\s*(\{|\()", function_text)
                    or "transfer(" in function_text
                    or "send(" in function_text
                )
                has_state_write = bool(
                    re.search(r"\b\w+\s*\[[^\]]+\]\s*=", function_text)
                    or re.search(r"\b\w+\s*=\s*[^=]", function_text)
                    or re.search(r"\b(delete|++|--)\s*\w+", function_text)
                )
                if has_external_call and has_state_write:
                    call_match = re.search(r"\.call\s*(\{|\()", function_text)
                    relative_line = (
                        function_text[:call_match.start()].count("\n") + 1
                        if call_match else 1
                    )
                    add_finding(
                        findings,
                        "重入风险（启发式）",
                        "中",
                        function_start + relative_line - 1,
                        "同一函数中检测到外部调用与状态写入，存在需要进一步核查的重入风险线索。",
                        "检查是否遵循先更新状态、后进行外部交互的模式，并考虑重入保护；需结合完整控制流人工判断。",
                    )
                in_function = False
                function_lines = []

    # 5. 敏感函数访问控制提示
    sensitive_names = (
        "withdraw", "transfer", "mint", "burn", "pause", "unpause",
        "setOwner", "changeOwner", "upgrade", "selfDestruct", "destroy",
    )
    access_markers = (
        "onlyOwner", "onlyAdmin", "onlyRole", "require(msg.sender",
        "require (msg.sender", "hasRole", "authorized",
    )

    for i, line in enumerate(lines, start=1):
        function_match = re.search(r"\bfunction\s+(\w+)", line)
        if function_match and function_match.group(1) in sensitive_names:
            nearby = "\n".join(lines[i - 1: min(len(lines), i + 5)])
            if not any(marker in nearby for marker in access_markers):
                add_finding(
                    findings,
                    "敏感函数访问控制",
                    "中",
                    i,
                    f"函数 {function_match.group(1)} 名称涉及敏感操作，附近未识别到常见访问控制标记。",
                    "确认该函数是否需要权限限制，并检查修饰符、角色校验和内部调用路径。",
                )

    # 6. Solidity 版本声明
    if not has_solidity_pragma(source):
        add_finding(
            findings,
            "Solidity 版本声明",
            "低",
            1,
            "未识别到有效的 pragma solidity 版本声明。",
            "根据项目编译环境添加适当的 pragma solidity 版本声明，并确认编译器版本兼容性。",
        )

    return findings


# -------------------- 页面导航 --------------------
page = st.sidebar.radio(
    "功能导航",
    ["智能合约安全检测", "检测历史记录", "系统介绍", "使用说明"],
)
st.sidebar.caption("ChainGuard AI · V4")


# -------------------- 智能合约安全检测 --------------------
if page == "智能合约安全检测":
    st.header("🔍 智能合约安全检测")
    st.info(
        "当前版本采用基础规则匹配与启发式检查，检测结果仅作为风险线索，"
        "需要结合完整合约和业务逻辑人工复核，不能替代专业安全审计。"
    )

    default_code = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SimpleStorage {
    uint256 public number;

    function setNumber(uint256 value) public {
        number = value;
    }
}
"""
    contract_code = st.text_area(
        "请输入或粘贴 Solidity 合约代码",
        value=default_code,
        height=320,
        help="建议粘贴完整合约源码，以便获得更有参考价值的检测线索。",
    )

    if st.button("开始安全检测", type="primary"):
        if not contract_code.strip():
            st.warning("请先输入 Solidity 合约代码。")
        else:
            findings = analyze_contract(contract_code)
            save_history(contract_code, findings)
            st.session_state["latest_findings"] = findings
            st.session_state["latest_contract"] = contract_code
            st.session_state["latest_scan_time"] = datetime.now().strftime(
                "%Y-%m-%d %H:%M:%S"
            )
            st.success("检测完成，结果已自动保存到检测历史记录。")

    if "latest_findings" in st.session_state:
        findings = st.session_state["latest_findings"]
        st.subheader("检测结果")

        total = len(findings)
        high_count = sum(1 for item in findings if item["风险等级"] == "高")
        medium_count = sum(1 for item in findings if item["风险等级"] == "中")
        low_count = sum(1 for item in findings if item["风险等级"] == "低")

        col1, col2, col3, col4 = st.columns(4)
        col1.metric("风险线索总数", total)
        col2.metric("高风险", high_count)
        col3.metric("中风险", medium_count)
        col4.metric("低风险", low_count)

        if findings:
            result_df = pd.DataFrame(findings)
            st.dataframe(result_df, use_container_width=True, hide_index=True)
            st.download_button(
                "下载本次检测 CSV 报告",
                data=result_df.to_csv(index=False).encode("utf-8-sig"),
                file_name="ChainGuardAI_检测报告.csv",
                mime="text/csv",
            )
        else:
            st.success("当前规则没有发现可识别的风险线索。")
            st.caption("这不代表合约已经通过完整安全审计。")

        st.caption(
            f"本次检测时间：{st.session_state.get('latest_scan_time', '未知')}"
        )


# -------------------- 检测历史记录 --------------------
elif page == "检测历史记录":
    st.header("🗂️ 检测历史记录")
    st.write("每次点击“开始安全检测”后，系统会自动保存检测时间、合约源码和检测结果。")

    history_df = load_history()
    if history_df.empty:
        st.info("目前还没有检测记录。请先进入“智能合约安全检测”页面完成一次检测。")
    else:
        st.dataframe(
            history_df.rename(
                columns={
                    "id": "记录编号",
                    "scan_time": "检测时间",
                    "risk_count": "风险线索数量",
                }
            ),
            use_container_width=True,
            hide_index=True,
        )

        record_ids = history_df["id"].tolist()
        selected_id = st.selectbox(
            "选择要查看的历史记录",
            record_ids,
            format_func=lambda value: (
                f"记录 #{value} · "
                f"{history_df.loc[history_df['id'] == value, 'scan_time'].iloc[0]} · "
                f"风险线索 "
                f"{history_df.loc[history_df['id'] == value, 'risk_count'].iloc[0]} 条"
            ),
        )

        record = load_history_detail(int(selected_id))
        if record:
            record_id, scan_time, saved_code, risk_count, result_json = record
            st.subheader(f"记录 #{record_id} 详情")
            st.caption(f"检测时间：{scan_time}　|　风险线索数量：{risk_count}")

            with st.expander("查看当时提交的合约源码", expanded=False):
                st.code(saved_code, language="solidity")

            saved_results = pd.DataFrame(
                json.loads(result_json),
                columns=["风险类型", "风险等级", "代码位置", "风险说明", "修复建议"],
            )
            if saved_results.empty:
                st.success("当时的规则检测没有发现可识别的风险线索。")
                st.caption("历史报告仍会包含完整表头；没有风险记录不代表通过完整安全审计。")
            else:
                st.dataframe(
                    saved_results,
                    use_container_width=True,
                    hide_index=True,
                )

            st.download_button(
                "下载该条历史检测 CSV 报告",
                data=saved_results.to_csv(index=False).encode("utf-8-sig"),
                file_name=f"ChainGuardAI_历史报告_{record_id}.csv",
                mime="text/csv",
                key=f"download_history_{record_id}",
            )

            st.divider()
            st.subheader("删除记录")
            confirm_one = st.checkbox(
                f"我确认删除记录 #{record_id}",
                key=f"confirm_delete_{record_id}",
            )
            if st.button(
                "删除当前选中的记录",
                disabled=not confirm_one,
                key=f"delete_one_{record_id}",
            ):
                delete_history(int(record_id))
                st.success(f"记录 #{record_id} 已删除。")
                st.rerun()

        st.divider()
        st.subheader("清空全部历史记录")
        confirm_all = st.checkbox(
            "我确认永久删除全部检测历史记录",
            key="confirm_delete_all",
        )
        if st.button("删除全部历史记录", disabled=not confirm_all):
            delete_all_history()
            st.success("全部历史记录已删除。")
            st.rerun()


# -------------------- 系统介绍 --------------------
elif page == "系统介绍":
    st.header("📘 系统介绍")
    st.markdown(
        """
**链知卫士（ChainGuard AI）** 是一个面向区块链专业学生和智能合约初学者的
Solidity 合约安全分析与辅助学习系统。

系统当前提供基础规则匹配和启发式风险提示，帮助使用者初步关注以下问题：

- `tx.origin` 身份验证使用风险
- 低级 `call` 调用返回值处理
- `delegatecall` 调用风险
- 外部调用与状态写入组合形成的重入风险线索
- 敏感函数的访问控制提示
- Solidity 版本声明检查

系统支持检测结果展示、CSV 报告导出和 SQLite 检测历史记录保存。
当前版本尚不等同于完整的语义分析或专业审计工具。
        """
    )


# -------------------- 使用说明 --------------------
elif page == "使用说明":
    st.header("📖 使用说明")
    st.markdown(
        """
1. 在“智能合约安全检测”页面粘贴或输入 Solidity 合约源码。
2. 点击“开始安全检测”。
3. 查看风险线索数量、风险等级、代码位置、风险说明和修复建议。
4. 可下载本次检测的 CSV 报告。
5. 每次检测会自动保存到“检测历史记录”页面。
6. 在历史记录中选择记录，可查看当时的合约源码和检测结果，也可下载历史报告。
7. 删除单条或全部记录前，需要先勾选确认框。

**注意：** 检测结果是辅助学习和初步排查线索。规则匹配可能出现误报或漏报，
请结合完整代码、编译器、依赖和业务逻辑进行人工复核。
        """
    )

st.divider()
st.caption("ChainGuard AI V4 · 基础规则检测与本地历史记录")
