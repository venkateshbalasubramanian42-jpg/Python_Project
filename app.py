import os

import matplotlib.pyplot as plt
import pandas as pd
import streamlit as st

st.set_page_config(page_title="ALB Log Analyzer", layout="wide")
st.title("AWS Load Balancer Log Analyzer")
st.write("Upload an ALB access log to see requests by client IP and HTTP status code.")


def parse_log(text):
    rows, skipped = [], 0
    for line in text.splitlines():
        parts = line.split()
        if not parts:
            continue
        if len(parts) > 8 and ":" in parts[3] and parts[8].isdigit():
            rows.append({"IP Address": parts[3].rsplit(":", 1)[0], "Status Code": parts[8]})
        else:
            skipped += 1
    return pd.DataFrame(rows, columns=["IP Address", "Status Code"]), skipped


def frequency(df, column):
    table = df[column].value_counts().reset_index()
    table.columns = [column, "Frequency"]
    return table


def show_section(df, column, color, filename):
    table = frequency(df, column)
    st.subheader(f"Hits per {column}")
    top = table.head(10)
    fig, ax = plt.subplots(figsize=(6, 4))
    ax.bar(top[column], top["Frequency"], color=color)
    ax.tick_params(axis="x", rotation=45)
    ax.set_ylabel("Frequency")
    st.pyplot(fig)
    plt.close(fig)
    st.dataframe(table, hide_index=True)
    st.download_button("Download CSV", table.to_csv(index=False), filename, "text/csv")


uploaded = st.file_uploader("Upload log file", type=["log", "txt"])
sample = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample.log")

text = None
if uploaded:
    text = uploaded.getvalue().decode("utf-8", errors="ignore")
elif os.path.exists(sample):
    st.info("Showing the sample log. Upload your own file to replace it.")
    with open(sample, encoding="utf-8", errors="ignore") as f:
        text = f.read()

if text is not None:
    df, skipped = parse_log(text)
    if df.empty:
        st.error("No valid ALB log lines found in this file.")
    else:
        errors = df["Status Code"].astype(int).ge(400).sum()
        a, b, c = st.columns(3)
        a.metric("Total requests", len(df))
        b.metric("Unique IPs", df["IP Address"].nunique())
        c.metric("Error rate (4xx/5xx)", f"{errors / len(df):.1%}")
        if skipped:
            st.warning(f"Skipped {skipped} lines that did not match the format.")
        left, right = st.columns(2)
        with left:
            show_section(df, "IP Address", "steelblue", "station_ip.csv")
        with right:
            show_section(df, "Status Code", "green", "status_code.csv")
