import streamlit as st
import psutil
import os
from datetime import datetime
from streamlit_autorefresh import st_autorefresh

# ===========================
# AUTO-REFRESH
# ===========================
# Auto-refresh every 5 seconds
st_autorefresh(interval=5000, key="system_monitor_refresh")

st.set_page_config(page_title="Local Threat Detection Dashboard", layout="wide")

st.title("🛡️ Local Threat Detection Dashboard")
st.caption("Real-time system monitoring • Suspicious behavior detection • Mini SIEM")

# ===========================
# MANUAL REFRESH BUTTON
# ===========================
if "refresh" not in st.session_state:
    st.session_state.refresh = 0

def manual_refresh():
    st.session_state.refresh += 1

st.sidebar.info("🔄 Auto-refreshing every 5 seconds")
st.sidebar.button("Manual Refresh", on_click=manual_refresh)

# ===========================
# SYSTEM OVERVIEW
# ===========================
st.subheader("System Overview")

cpu = psutil.cpu_percent(interval=1)
ram = psutil.virtual_memory().percent

col1, col2 = st.columns(2)
col1.metric("CPU Usage", f"{cpu}%")
col2.metric("RAM Usage", f"{ram}%")

# ===========================
# RUNNING PROCESSES
# ===========================
st.subheader("Running Processes (Top 10 by CPU)")

process_list = []
for proc in psutil.process_iter(attrs=['pid', 'name', 'cpu_percent', 'memory_percent']):
    process_list.append(proc.info)

top_processes = sorted(process_list, key=lambda x: x['cpu_percent'], reverse=True)[:10]
st.dataframe(top_processes, use_container_width=True)

# ===========================
# NETWORK CONNECTIONS
# ===========================
st.subheader("Active Network Connections")

connections = []
for c in psutil.net_connections(kind='inet'):
    if c.raddr:
        try:
            connections.append({
                "Local Address": f"{c.laddr.ip}:{c.laddr.port}",
                "Remote Address": f"{c.raddr.ip}:{c.raddr.port}",
                "Status": c.status,
                "PID": c.pid
            })
        except:
            pass

st.dataframe(connections[:20], use_container_width=True)

# ===========================
# FILE SYSTEM MONITORING
# ===========================
st.subheader("Filesystem Monitoring (Temp + Current Folder)")

suspicious_files = []

watch_paths = ["./"]

temp_path = os.getenv("TEMP")
if temp_path:
    watch_paths.append(temp_path)

now = datetime.now()

for path in watch_paths:
    try:
        for f in os.listdir(path):
            full = os.path.join(path, f)
            if os.path.isfile(full):
                created = datetime.fromtimestamp(os.path.getctime(full))
                if (now - created).seconds < 60:
                    suspicious_files.append({
                        "File": full,
                        "Created": created.strftime("%Y-%m-%d %H:%M:%S")
                    })
    except Exception:
        pass

if suspicious_files:
    st.warning("⚠️ Suspicious new files detected")
    st.dataframe(suspicious_files, use_container_width=True)
else:
    st.success("No new suspicious files found.")

# ===========================
# THREAT DETECTION ENGINE
# ===========================
st.subheader("Suspicious Activity Detection Engine")

alerts = []

# Rule 1: High CPU
if cpu > 80:
    alerts.append("High CPU usage – possible malicious or runaway process.")

# Rule 2: Unknown remote connections
for conn in connections:
    ip = conn["Remote Address"].split(":")[0]
    if ip.startswith("0.") or ip.startswith("127.") or ip == "":
        continue
    if ip.startswith("0.0.0.0"):
        alerts.append(f"Process communicating with undefined remote: {conn['Remote Address']}")

# Rule 3: Windows temp folder suspicious processes
for proc in psutil.process_iter(['pid', 'exe']):
    try:
        exe = proc.info['exe']
        if exe and temp_path and exe.startswith(temp_path):
            alerts.append(f"Process running from TEMP directory: PID {proc.info['pid']} ({exe})")
    except:
        pass

# Display alerts
if alerts:
    for a in alerts:
        st.error("🚨 " + a)
else:
    st.success("No suspicious activity detected.")
