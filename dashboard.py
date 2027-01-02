import streamlit as st
import pandas as pd
import logsentry

st.set_page_config(
    page_title="LogSentry Security Dashboard",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 LogSentry Security Dashboard")
st.caption("Cybersecurity | Authentication Monitoring")

st.sidebar.header("Security Log Analysis")

log_format = st.sidebar.selectbox(
    "Select log format",
    ["standard", "linux"]
)

uploaded_file = st.sidebar.file_uploader(
    "Upload authentication log",
    type=["log", "txt"]
)

if uploaded_file is None:
    st.info("Upload a standard or Linux authentication log to begin.")
    st.stop()

# Read uploaded file
try:
    content = uploaded_file.getvalue().decode(
        "utf-8",
        errors="replace"
    )

    if not content.strip():
        st.error("The uploaded log file is empty.")
        st.stop()

    entries = []
    malformed = 0

    # Parse uploaded data using existing LogSentry functions
    for line in content.splitlines():

        if not line.strip():
            continue

        if log_format == "standard":
            entry = logsentry.parse_line(line)
        else:
            entry = logsentry.parse_linux_line(line)

        if entry is None:
            malformed += 1

        elif entry != logsentry.IGNORED:
            entries.append(entry)

    if not entries:
        st.warning("No valid login records were found.")
        st.stop()

    alerts = logsentry.build_alerts(entries)

except Exception as error:
    st.error(f"Could not analyze the uploaded file: {error}")
    st.stop()

# Calculate login statistics
df = pd.DataFrame(entries)

total = len(df)

failed = len(df[df["status"] == "FAILED"])

successful = len(df[df["status"] == "SUCCESS"])

alert_count = len(alerts)

st.success("Log file analyzed successfully!")

# Summary metrics
st.subheader("📊 Login Activity Overview")

col1, col2, col3, col4 = st.columns(4)

col1.metric("Total Logins", total)

col2.metric("Successful Logins", successful)

col3.metric("Failed Logins", failed)

col4.metric("Security Alerts", alert_count)

st.divider()

# Failed login chart
st.subheader("📈 Failed Logins Over Time")

failed_df = df[df["status"] == "FAILED"].copy()

if not failed_df.empty:

    failed_df["timestamp"] = pd.to_datetime(
        failed_df["timestamp"]
    )

    failed_df["minute"] = (
        failed_df["timestamp"].dt.floor("min")
    )

    chart_data = (
        failed_df.groupby("minute")
        .size()
        .rename("Failed Logins")
    )

    st.line_chart(chart_data)

else:
    st.info("No failed login attempts detected.")

st.divider()

# Flagged IP addresses
st.subheader("🚨 Security Alerts")

if alerts:

    alerts_df = pd.DataFrame(alerts)

    st.dataframe(
        alerts_df,
        use_container_width=True,
        hide_index=True
    )

    st.subheader("🌐 Flagged IP Addresses")

    flagged_ips = []

    for alert in alerts:

        for ip in alert["ip"].split(";"):

            flagged_ips.append({
                "IP Address": ip,
                "Detection Rule": alert["rule_name"],
                "Event Count": alert["count"]
            })

    flagged_df = pd.DataFrame(flagged_ips)

    st.dataframe(
        flagged_df,
        use_container_width=True,
        hide_index=True
    )

else:
    st.success("No suspicious login activity detected.")

st.divider()

# Data quality
st.subheader("📋 Log Quality")

col1, col2 = st.columns(2)

col1.metric("Valid Records", total)

col2.metric("Malformed Records", malformed)

st.caption(
    "LogSentry is an educational cybersecurity project. "
    "All sample log data is fictional."
)
