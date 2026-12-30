
import streamlit as st
import pandas as pd
import plotly.express as px
from datetime import datetime, timedelta, timezone

st.set_page_config(
    page_title="Authentication Failure Analyzer",
    page_icon="🔐",
    layout="wide"
)

st.title("🔐 Authentication Failure and Lockout Analyzer")

st.markdown("""
**Project by Anish Kumar**  
Electronics and Communication Engineering (ECE)  
Roll No.: 2500320310019  
Admission No.: 2025B03110200
""")

EVENTS = {
    4624: "Successful logon",
    4625: "Failed logon",
    4740: "Account locked out",
    4767: "Account unlocked"
}


def generate_sample():
    now = datetime.now(timezone.utc).replace(
        second=0, microsecond=0
    )

    rows = []

    # Normal user activity
    for i in range(18):
        t = now - timedelta(hours=23) + timedelta(minutes=i * 72)
        rows.append([
            t.isoformat(),
            4624 if i % 3 else 4625,
            f"user{i % 6 + 1}",
            f"192.168.1.{20 + i % 8}"
        ])

    # Brute-force activity
    for i in range(12):
        t = now - timedelta(hours=8) + timedelta(minutes=i * 2)
        rows.append([
            t.isoformat(), 4625, "admin", "203.0.113.45"
        ])

    rows.append([
        (now - timedelta(hours=7, minutes=30)).isoformat(),
        4740, "admin", "203.0.113.45"
    ])

    # Password spraying activity
    for i in range(12):
        t = now - timedelta(hours=4) + timedelta(minutes=i * 2)
        rows.append([
            t.isoformat(),
            4625,
            f"staff{i % 6 + 1}",
            "198.51.100.23"
        ])

    rows.extend([
        [(now - timedelta(hours=2)).isoformat(),
         4624, "admin", "203.0.113.45"],
        [(now - timedelta(hours=1)).isoformat(),
         4767, "admin", "192.168.1.10"]
    ])

    return pd.DataFrame(
        rows,
        columns=["time", "event_id", "user", "ip"]
    ).sort_values("time")


def prepare_data(df):
    required = {"time", "event_id", "user", "ip"}

    if not required.issubset(df.columns):
        raise ValueError(
            "CSV must contain: time, event_id, user, ip"
        )

    df = df.copy()
    df["time"] = pd.to_datetime(
        df["time"], utc=True, errors="coerce"
    )
    df["event_id"] = pd.to_numeric(
        df["event_id"], errors="coerce"
    )

    df = df.dropna(subset=["time", "event_id"])
    df["event_id"] = df["event_id"].astype(int)
    df["user"] = df["user"].fillna("unknown").astype(str)
    df["ip"] = df["ip"].fillna("unknown").astype(str)

    return df.sort_values("time").reset_index(drop=True)


def detect_attacks(df, threshold):
    findings = []

    failures = df[df.event_id == 4625]

    # Brute-force detection
    for (user, ip), group in failures.groupby(["user", "ip"]):
        times = group.sort_values("time")["time"].tolist()

        left = 0
        peak = 0

        for right, current in enumerate(times):
            while current - times[left] > pd.Timedelta(minutes=10):
                left += 1

            peak = max(peak, right - left + 1)

        if peak >= threshold:
            findings.append({
                "Attack": "Brute-force pattern",
                "Account": user,
                "Source IP": ip,
                "Evidence": f"{peak} failures in 10 minutes",
                "Severity": "High"
            })

    # Password spraying detection
    for ip, group in failures.groupby("ip"):
        group = group.sort_values("time")
        times = group["time"].tolist()

        left = 0
        maximum = 0

        for right, current in enumerate(times):
            while current - times[left] > pd.Timedelta(minutes=30):
                left += 1

            accounts = group.iloc[left:right + 1]["user"].nunique()
            maximum = max(maximum, accounts)

        if maximum >= 5:
            findings.append({
                "Attack": "Possible password spraying",
                "Account": f"{maximum} accounts",
                "Source IP": ip,
                "Evidence": f"Failures across {maximum} accounts in 30 minutes",
                "Severity": "Medium"
            })

    # Successful login after repeated failures
    for (user, ip), group in df.groupby(["user", "ip"]):
        group = group.sort_values("time")

        for _, success in group[group.event_id == 4624].iterrows():
            previous = group[
                (group.event_id == 4625) &
                (group.time < success.time) &
                (group.time >= success.time - pd.Timedelta(minutes=15))
            ]

            if len(previous) >= 5:
                findings.append({
                    "Attack": "Success after repeated failures",
                    "Account": user,
                    "Source IP": ip,
                    "Evidence": f"{len(previous)} failures before success",
                    "Severity": "Critical"
                })
                break

    return findings


def explain_lockouts(df):
    results = []

    lockouts = df[df.event_id == 4740]

    for _, lock in lockouts.iterrows():

        previous = df[
            (df.user == lock.user) &
            (df.event_id == 4625) &
            (df.time <= lock.time) &
            (df.time >= lock.time - pd.Timedelta(minutes=30))
        ]

        if previous.empty:
            source = "Unknown"
            count = 0
            cause = "Insufficient preceding log data"

        else:
            counts = previous.ip.value_counts()
            source = counts.index[0]
            count = int(counts.iloc[0])

            intervals = (
                previous[previous.ip == source]
                .sort_values("time")["time"]
                .diff()
                .dt.total_seconds()
                .dropna()
            )

            if len(intervals) >= 3 and intervals.std() < 5:
                cause = "Possible stale saved credentials"
            else:
                cause = "Repeated incorrect passwords; investigate source"

        results.append({
            "Locked at": lock.time.strftime("%Y-%m-%d %H:%M UTC"),
            "Account": lock.user,
            "Main source": source,
            "Failures before lock": count,
            "Likely cause": cause
        })

    return pd.DataFrame(results)


# Sidebar settings
st.sidebar.header("Analysis Settings")

source = st.sidebar.radio(
    "Log source",
    ["Built-in sample (24 hours)", "My CSV file"]
)

threshold = st.sidebar.slider(
    "Brute-force threshold",
    3, 20, 8
)

timeline_filter = st.sidebar.selectbox(
    "Show in timeline",
    ["Everything", "Attack findings", "Lockouts"]
)

uploaded = None

if source == "My CSV file":
    uploaded = st.sidebar.file_uploader(
        "Upload CSV file",
        type=["csv"]
    )

if source == "My CSV file" and uploaded is None:
    st.info("Upload your CSV file to begin analysis.")
    st.stop()

try:
    if source == "Built-in sample (24 hours)":
        raw = generate_sample()
    else:
        raw = pd.read_csv(uploaded)

    df = prepare_data(raw)

except Exception as error:
    st.error(str(error))
    st.stop()

if df.empty:
    st.warning("No valid events found.")
    st.stop()


# Analysis
findings = detect_attacks(df, threshold)
lockouts = explain_lockouts(df)

failures = df[df.event_id == 4625]
successes = df[df.event_id == 4624]
locked = df[df.event_id == 4740]

# Dashboard metrics
c1, c2, c3, c4 = st.columns(4)

c1.metric("Total Events", len(df))
c2.metric("Failed Logons", len(failures))
c3.metric("Account Lockouts", len(locked))
c4.metric("Attack Findings", len(findings))


# Failure chart
st.subheader("Failures and lockouts across the day")

if not failures.empty:
    chart = (
        failures.set_index("time")
        .resample("15min")
        .size()
        .rename("Failed Logons")
        .reset_index()
    )

    fig = px.bar(
        chart,
        x="time",
        y="Failed Logons",
        title="Failed logons per 15 minutes"
    )

    st.plotly_chart(fig, use_container_width=True)
else:
    st.info("No failed logons found.")


# Attack findings
left, right = st.columns(2)

with left:
    st.subheader("Attack Findings")

    if findings:
        st.dataframe(
            pd.DataFrame(findings),
            use_container_width=True,
            hide_index=True
        )
    else:
        st.success("No suspicious patterns detected.")

with right:
    st.subheader("Event Distribution")

    distribution = (
        df.event_id
        .map(lambda x: EVENTS.get(x, f"Event {x}"))
        .value_counts()
        .rename_axis("Event")
        .reset_index(name="Count")
    )

    fig = px.pie(
        distribution,
        names="Event",
        values="Count",
        hole=0.4
    )

    st.plotly_chart(fig, use_container_width=True)


# Timeline
st.subheader("Event Timeline")

timeline = df.copy()
timeline["Event"] = timeline.event_id.map(
    lambda x: EVENTS.get(x, f"Event {x}")
)

if timeline_filter == "Lockouts":
    timeline = timeline[timeline.event_id.isin([4740, 4767])]

elif timeline_filter == "Attack findings":
    suspicious = {
        (item["Account"], item["Source IP"])
        for item in findings
        if item["Attack"] == "Brute-force pattern"
    }

    timeline = timeline[
        (timeline.event_id == 4625) &
        timeline.apply(
            lambda row: (row.user, row.ip) in suspicious,
            axis=1
        )
    ]

if not timeline.empty:
    st.dataframe(
        timeline[["time", "event_id", "Event", "user", "ip"]]
        .sort_values("time", ascending=False),
        use_container_width=True,
        hide_index=True
    )
else:
    st.info("No events match this filter.")


# Lockout explanations
st.subheader("Why each account was locked")

if lockouts.empty:
    st.info("No account lockouts found.")
else:
    st.dataframe(
        lockouts,
        use_container_width=True,
        hide_index=True
    )


# Recommendations
st.subheader("Recommended Monitoring and Policy Changes")

recommendations = [
    "Enable Multi-Factor Authentication (MFA).",
    "Use a moderate account lockout threshold.",
    "Rate-limit login attempts by IP address and account.",
    "Monitor successful logins following repeated failures.",
    "Check saved passwords on phones and connected devices.",
    "Monitor scheduled tasks and services using old credentials.",
    "Centralise security logs for easier investigation.",
    "Restrict remote access services using secure gateways or VPN."
]

for recommendation in recommendations:
    st.markdown(f"- {recommendation}")


with st.expander("CSV Format and Event ID Reference"):

    st.code(
        "time,event_id,user,ip\n"
        "2026-12-16T09:00:00Z,4625,admin,203.0.113.10\n"
        "2026-12-16T09:01:00Z,4740,admin,203.0.113.10"
    )

    st.markdown("""
    - 4624: Successful logon
    - 4625: Failed logon
    - 4740: Account locked out
    - 4767: Account unlocked
    """)

st.divider()

st.caption(
    "Educational project by Parikshit Malik | ECE | "
    "Synthetic sample data. Detection findings are indicators, "
    "not proof of malicious activity."
)
