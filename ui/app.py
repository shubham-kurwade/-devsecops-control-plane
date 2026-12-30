import requests
import streamlit as st

API_URL = "http://127.0.0.1:8000"

st.set_page_config(page_title="DevSecOps Control Plane", layout="wide")
st.title("DevSecOps Control Plane")

with st.sidebar:
    st.header("Actions")
    import_path = st.text_input("JSON file path", value="reports/normalized.json")
    if st.button("Import JSON into SQLite"):
        try:
            r = requests.post(
                f"{API_URL}/findings/import-file",
                params={"path": import_path},
                timeout=5,
            )
            if r.status_code == 404:
                st.warning(f"File not found: {import_path}")
            else:
                r.raise_for_status()
                st.success(f"Imported: {r.json()}")
                st.rerun()
        except Exception as exc:
            st.error(f"Import failed: {exc}")

status_filter = st.selectbox("Filter by status", ["ALL", "OPEN", "APPROVED", "REJECTED"])

params = {} if status_filter == "ALL" else {"status": status_filter}

try:
    resp = requests.get(f"{API_URL}/findings", params=params, timeout=5)
    resp.raise_for_status()
    findings = resp.json()
except Exception as exc:
    st.error(f"Could not reach API at {API_URL}: {exc}")
    st.stop()

col1, col2, col3 = st.columns(3)
col1.metric("Shown", len(findings))
col2.metric("Open", sum(1 for f in findings if f["status"] == "OPEN"))
col3.metric("Approved", sum(1 for f in findings if f["status"] == "APPROVED"))

st.divider()

if not findings:
    st.info("No findings match this filter.")
else:
    for item in findings:
        fid = item["id"]
        with st.container(border=True):
            left, right = st.columns([4, 1])
            with left:
                st.markdown(f"**#{fid} · [{item['severity']}] {item['scanner']} / {item['rule_id']}** — `{item['status']}`")
                st.caption(item["resource"])
                st.write(item["message"])
            with right:
                if st.button("Approve", key=f"approve_{fid}"):
                    requests.post(f"{API_URL}/findings/{fid}/approve", timeout=5)
                    st.rerun()
                if st.button("Reject", key=f"reject_{fid}"):
                    requests.post(f"{API_URL}/findings/{fid}/reject", timeout=5)
                    st.rerun()
