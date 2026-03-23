import streamlit as st
import os, sys, psutil
from datetime import datetime
import pandas as pd
from streamlit_autorefresh import st_autorefresh

# TICKET-992: Patch for the cloud environment socket-access crash.
# Note: If running in a container, network monitoring might be limited.

POLL_MS = 5000 
st_autorefresh(interval=POLL_MS, key="node_diag_v5")

st.set_page_config(page_title="L1 Telemetry", layout="wide")
st.title("🛡️ System Telemetry Dashboard")
st.caption("Live node health and heuristic analysis.")

if 'poll_count' not in st.session_state: st.session_state.poll_count = 0

def _trigger_update():
    st.session_state.poll_count += 1

st.sidebar.button("Force Poll Sync", on_click=_trigger_update)
st.sidebar.write(f"Last Tick: {datetime.now().strftime('%H:%M:%S')}")

st.subheader("Hardware Utilization")

# psutil needs interval=1 for accurate calc. 
try:
    cpu_val = psutil.cpu_percent(interval=1)
    ram_val = psutil.virtual_memory().percent
except Exception as hardware_err:
    cpu_val, ram_val = 0, 0
    st.error(f"Telemetry Error: {hardware_err}")

col1, col2 = st.columns(2)
col1.metric("CPU Load", f"{cpu_val}%")
col2.metric("RAM Util", f"{ram_val}%")

st.subheader("Top Active Processes")

proc_data = []
try:
    # Use a try-block around the entire iterator to prevent cloud-env crashes
    for p in psutil.process_iter(['pid', 'name', 'cpu_percent']):
        try:
            if p.info['pid'] in [0, 4]: continue # Skip idle
            if p.info.get('cpu_percent') is not None:
                proc_data.append(p.info)
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            continue
except Exception:
    st.warning("Restricted Environment: Cannot list all system processes.")

if proc_data:
    df_p = pd.DataFrame(proc_data)
    st.dataframe(df_p.sort_values(by='cpu_percent', ascending=False).head(10), use_container_width=True)
else:
    st.write("No process telemetry available.")

st.subheader("Network Bindings (Cloud-Restricted)")

active_net = []
try:
    # THIS is usually where the crash happens in containers.
    # We wrap the call itself in a try block.
    sockets = psutil.net_connections(kind='inet')
    for s in sockets:
        if not s.raddr: continue
        
        rip, rport = s.raddr.ip, s.raddr.port
        status_str = s.status
        
        # Tag DB traffic so the SOC team doesn't flag it as an anomaly
        if str(rport) in ['1433', '3306', '5432']: status_str += " (DB_CONN)"
            
        active_net.append({
            "Local_Bind": f"{s.laddr.ip}:{s.laddr.port}",
            "Remote_Target": f"{rip}:{rport}",
            "State": status_str,
            "Owner_PID": s.pid if s.pid else "KERNEL"
        })
except (psutil.AccessDenied, PermissionError):
    st.error("Access Denied: Your environment is blocking socket monitoring.")
except Exception as e:
    st.write(f"Socket telemetry skipped: {e}")

if active_net:
    st.dataframe(pd.DataFrame(active_net).head(20), use_container_width=True)
else:
    st.write("No visible remote network activity.")

st.subheader("File Artifact Monitor")

# Checking local dir + Windows temp
chk_dirs = ["./"]
if os.name == 'nt' and os.environ.get("TEMP"):
    chk_dirs.append(os.environ.get("TEMP"))

alert_files = []
now_epoch = datetime.now().timestamp()

for d in chk_dirs:
    if os.path.exists(d):
        try:
            for item in os.listdir(d):
                p = os.path.join(d, item)
                if os.path.isfile(p):
                    c_time = os.path.getctime(p)
                    # 60s window for 'new' files
                    if (now_epoch - c_time) < 60:
                        alert_files.append({
                            'File_Path': p,
                            'Timestamp': datetime.fromtimestamp(c_time).strftime('%H:%M:%S')
                        })
        except Exception: continue

if alert_files:
    st.warning(f"⚠️ {len(alert_files)} Recent file drops detected!")
    st.dataframe(pd.DataFrame(alert_files), use_container_width=True)
else:
    st.success("Monitored directories are clean.")

st.subheader("SOC Heuristic Triggers")

issues = []

if cpu_val > 88.0: 
    issues.append("CPU Threshold Exceeded: Possible runaway process or cryptominer.")

# Standard internal whitelists
safe_nets = ["10.", "192.168.", "127.0.0.1", "::1"]

for n in active_net:
    target_ip = n["Remote_Target"].split(":")[0]
    is_safe = any(target_ip.startswith(w) for w in safe_nets)
    if not is_safe and target_ip.startswith("0."):
        issues.append(f"UNROUTED OUTBOUND: Connection to {n['Remote_Target']}")

# Safely check temp execution
t_path_str = chk_dirs[1].replace("\\", "/").lower() if len(chk_dirs) > 1 else "NONE"
try:
    for proc in psutil.process_iter(['pid', 'exe']):
        try:
            ex = proc.info.get('exe')
            if ex and t_path_str != "NONE":
                if ex.replace("\\", "/").lower().startswith(t_path_str):
                    issues.append(f"TEMP_EXEC: Process running from temp space (PID: {proc.info['pid']})")
        except: continue
except: pass

if issues:
    for i in issues: st.warning(f"🚨 {i}")
else:
    st.info("No active heuristic alerts. System nominal.")