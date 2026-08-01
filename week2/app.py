from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import streamlit as st

try:
    from week2.search import search_index
    from week2.indexer import build
except ModuleNotFoundError:  # runner adds `week2/` instead of repository root
    from search import search_index
    from indexer import build

ROOT = Path(__file__).parent
DB = ROOT / "data" / "sentinel.db"
MANIFEST = ROOT / "config" / "sources.json"
KNOWLEDGE = ROOT / "data" / "knowledge_base.jsonl"

st.set_page_config(page_title="Project Sentinel — Week 2", page_icon="🛡️", layout="wide")


@st.cache_data
def db_stats(db_path: str) -> dict:
    conn = sqlite3.connect(db_path)
    try:
        return {
            "observations": conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0],
            "canonical": conn.execute("SELECT COUNT(DISTINCT canonical_id) FROM findings").fetchone()[0],
            "knowledge": conn.execute("SELECT COUNT(*) FROM knowledge").fetchone()[0],
            "datasets": conn.execute("SELECT dataset, COUNT(*) FROM findings GROUP BY dataset ORDER BY dataset").fetchall(),
            "tools": conn.execute("SELECT tool, COUNT(*) FROM findings GROUP BY tool ORDER BY COUNT(*) DESC").fetchall(),
            "severities": conn.execute("SELECT severity, COUNT(*) FROM findings GROUP BY severity ORDER BY COUNT(*) DESC").fetchall(),
        }
    finally:
        conn.close()


@st.cache_resource
def ensure_index(db_path: str) -> dict[str, int]:
    """Build the ignored/rebuildable SQLite index on first local or cloud startup."""
    path = Path(db_path)
    if path.exists():
        return {"findings": -1, "knowledge": -1}
    path.parent.mkdir(parents=True, exist_ok=True)
    return build(MANIFEST, path, KNOWLEDGE)


def decode_tags(value) -> list[str]:
    if isinstance(value, list):
        return value
    try:
        result = json.loads(value or "[]")
        return result if isinstance(result, list) else []
    except (TypeError, json.JSONDecodeError):
        return []


st.title("🛡️ Project Sentinel — Week 2")
st.caption("Multi-source normalization · SQLite FTS5 retrieval · WebGoat + OWASP Benchmark")

try:
    with st.spinner("Đang chuẩn bị search index..."):
        ensure_index(str(DB))
except Exception as exc:
    st.error("Không thể build search index. Vui lòng xem deployment logs hoặc chạy `python week2/indexer.py` ở local.")
    st.exception(exc)
    st.stop()

stats = db_stats(str(DB))
m1, m2, m3 = st.columns(3)
m1.metric("Scanner observations", f"{stats['observations']:,}")
m2.metric("Canonical groups", f"{stats['canonical']:,}", help="Nhóm deterministic; không phải số lỗ hổng đã xác minh.")
m3.metric("Knowledge documents", stats["knowledge"])

search_tab, overview_tab, guide_tab = st.tabs(["🔎 Search", "📊 Overview", "📘 Hướng dẫn"])

with search_tab:
    st.markdown("#### Tìm kiến thức và scan findings")
    st.write("Thử nhanh: `SQL Injection`, `SQLi`, `XSS`, `CWE-89`, `CWE-79`, `Path Traversal`, `SSRF`.")
    with st.form("search_form"):
        query = st.text_input("Tên lỗ hổng, CWE hoặc từ khóa", placeholder="Ví dụ: CWE-89")
        c1, c2, c3 = st.columns([2, 2, 1])
        dataset = c1.selectbox("Dataset", ["all", "webgoat", "owasp-benchmark"])
        severity = c2.selectbox("Severity", ["all", "critical", "high", "medium", "low", "info"])
        limit = c3.selectbox("Top K", [5, 10, 20], index=1)
        submitted = st.form_submit_button("Tìm kiếm", type="primary", width="stretch")

    if submitted and not query.strip():
        st.warning("Hãy nhập ít nhất một tên lỗ hổng, CWE hoặc từ khóa.")
    elif query.strip():
        knowledge_hits = search_index(DB, query, "knowledge", limit)
        finding_hits = search_index(DB, query, "findings", limit, None if dataset == "all" else dataset, None if severity == "all" else severity)
        st.markdown(f"**Kết quả:** {len(knowledge_hits)} tài liệu · {len(finding_hits)} scanner observations")

        left, right = st.columns([1, 1.35])
        with left:
            st.markdown("##### Knowledge base")
            if not knowledge_hits:
                st.info("Không tìm thấy knowledge document phù hợp.")
            for hit in knowledge_hits:
                with st.expander(hit.get("title", "Untitled")):
                    st.write(hit.get("content", ""))
                    st.caption(f"Nguồn: {hit.get('source') or 'Chưa khai báo'}")
                    tags = decode_tags(hit.get("tags"))
                    if tags:
                        st.caption("Tags: " + ", ".join(tags))

        with right:
            st.markdown("##### Scan findings")
            if not finding_hits:
                st.info("Không có finding phù hợp với query và bộ lọc hiện tại.")
            for hit in finding_hits:
                line = hit.get("line_start") or "?"
                label = f"[{str(hit.get('severity', 'info')).upper()}] {hit.get('title', 'Untitled')}"
                with st.expander(label):
                    st.caption(f"Dataset: {hit.get('dataset')} · Tool: {hit.get('tool')} · CWE: {hit.get('cwe')} · Canonical: {hit.get('canonical_id')}")
                    st.code(f"{hit.get('file_or_url')}:{line}", language=None)
                    st.write(hit.get("description") or "Không có mô tả.")
                    if hit.get("evidence"):
                        st.markdown("**Evidence**")
                        st.code(str(hit["evidence"])[:2500])
                    if hit.get("recommendation"):
                        st.markdown("**Recommendation**")
                        st.write(hit["recommendation"])
                    st.caption(f"Artifact: {hit.get('source_artifact')} · Run: {hit.get('run_id')}")
            if finding_hits:
                st.download_button("⬇️ Tải findings JSON", json.dumps(finding_hits, ensure_ascii=False, indent=2), file_name="sentinel-search-results.json", mime="application/json")

with overview_tab:
    st.markdown("#### Thành phần của index")
    a, b, c = st.columns(3)
    a.dataframe([{"dataset": k, "observations": v} for k, v in stats["datasets"]], hide_index=True, width="stretch")
    b.dataframe([{"tool": k, "observations": v} for k, v in stats["tools"]], hide_index=True, width="stretch")
    c.dataframe([{"severity": k, "observations": v} for k, v in stats["severities"]], hide_index=True, width="stretch")
    st.info("Observation là output của một scanner. Nhiều observations có thể mô tả cùng một lỗ hổng; canonical group là phép gom deterministic ban đầu, chưa thay thế human validation.")

with guide_tab:
    st.markdown("""
#### Cách demo trong 3 phút

1. Mở tab **Search**.
2. Tìm `SQL Injection` với Dataset=`all`, Severity=`all`.
3. Tìm `CWE-89` với Dataset=`owasp-benchmark` để chứng minh ingest benchmark.
4. Tìm `XSS` hoặc `CWE-79`, rồi mở một finding để xem evidence, recommendation và provenance.
5. Chọn **Tải findings JSON** để xuất dữ liệu cho Agent ở tuần tiếp theo.

#### Cách đọc kết quả

- **Knowledge base** giải thích loại lỗ hổng và biện pháp phòng tránh.
- **Scan findings** là observations do scanner tạo ra, chưa mặc định là lỗ hổng đã xác nhận.
- **Dataset/Tool/Run/Artifact** cho phép truy ngược nguồn dữ liệu.
- **Canonical ID** là khóa gom deterministic, không phải CVE hoặc ground-truth ID.

#### Khi không có kết quả

Đặt Dataset và Severity về `all`, kiểm tra chính tả hoặc thử CWE tương ứng. Nếu dữ liệu thay đổi, chạy lại `python week2/indexer.py`.
""")
