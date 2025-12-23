import streamlit as st
import requests
import pandas as pd

API = "http://localhost:8000"

#========================================================
# load
#================================================
@st.cache_data(show_spinner=False)
def load(endpoint):
    try:
        r = requests.get(API + endpoint, timeout=10)
        r.raise_for_status()
        data = r.json()

        if isinstance(data, list):
            return pd.DataFrame(data)
        elif isinstance(data, dict):
            return pd.DataFrame([data])
        else:
            return pd.DataFrame()

    except requests.exceptions.ConnectionError:
        st.error("🚫 Backend API not running (FastAPI on port 8000)")
        return pd.DataFrame()

    except requests.exceptions.RequestException as e:
        st.error(f"API Error: {e}")
        return pd.DataFrame()



# @st.cache_data(show_spinner=False)
# def load(endpoint):
#     try:
#         r = requests.get(API + endpoint, timeout=10)
#         r.raise_for_status()
#         return r.json()
#     except requests.exceptions.ConnectionError:
#         st.error("🚫 Backend API not running (FastAPI on port 8000)")
#         return {}
#     except requests.exceptions.Timeout:
#         st.error("⏱ Backend API timeout")
#         return {}
#     except requests.exceptions.RequestException as e:
#         st.error(f"API Error: {e}")
#         return {}



#================================================================
# @st.cache_data(ttl=120)
# def load(endpoint):
#     r = requests.get(API + endpoint, timeout=10)
#     r.raise_for_status()
#     return pd.DataFrame(r.json())
# ======================================================================
@st.cache_data(ttl=60)
def load_scan_metadata():
    try:
        r = requests.get(API + "/scan/metadata")
        return r.json()
    except Exception:
        return {"scan_type": "Normal"}
    







def get_shodan_data():
    """
    Mock / master Shodan threat intelligence data loader.
    Replace with real Shodan API later.
    """
    return [
        {
            "ip": "192.168.1.10",
            "ports": [22, 80],
            "org": "Example ISP",
            "risk": "High"
        },
        {
            "ip": "192.168.1.20",
            "ports": [443],
            "org": "Cloud Provider",
            "risk": "Medium"
        }
    ]
