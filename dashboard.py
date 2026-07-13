import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import requests
import os

# Configuration
API_URL = os.getenv("API_URL", "http://localhost:8000")


def get_auth_token(email: str, password: str) -> str:
    """Get JWT token from API."""
    response = requests.post(
        f"{API_URL}/auth/login",
        json={"email": email, "password": password}
    )
    if response.status_code == 200:
        return response.json()["access_token"]
    return None


def get_headers(token: str) -> dict:
    """Get headers with authorization token."""
    return {"Authorization": f"Bearer {token}"}


def get_login_logs(token: str, skip: int = 0, limit: int = 100) -> list:
    """Get login logs from API."""
    response = requests.get(
        f"{API_URL}/logs/",
        params={"skip": skip, "limit": limit},
        headers=get_headers(token)
    )
    if response.status_code == 200:
        return response.json()
    return []


def get_login_stats(token: str) -> dict:
    """Get login statistics from API."""
    response = requests.get(
        f"{API_URL}/logs/stats",
        headers=get_headers(token)
    )
    if response.status_code == 200:
        return response.json()
    return {}


def main():
    """Main Streamlit application."""
    st.set_page_config(
        page_title="Login Anomaly Detection Dashboard",
        page_icon="🔒",
        layout="wide"
    )
    
    st.title("🔒 Login Anomaly Detection Dashboard")
    st.markdown("Real-time monitoring and analysis of login security events")
    
    # Sidebar for authentication
    with st.sidebar:
        st.header("Authentication")
        
        if "token" not in st.session_state:
            st.session_state.token = None
        
        if st.session_state.token is None:
            email = st.text_input("Email")
            password = st.text_input("Password", type="password")
            
            if st.button("Login"):
                token = get_auth_token(email, password)
                if token:
                    st.session_state.token = token
                    st.success("Login successful!")
                    st.rerun()
                else:
                    st.error("Invalid credentials")
        else:
            st.success("Authenticated")
            if st.button("Logout"):
                st.session_state.token = None
                st.rerun()
    
    # Check authentication
    if st.session_state.token is None:
        st.warning("Please login to access the dashboard")
        return
    
    token = st.session_state.token
    
    # Get statistics
    stats = get_login_stats(token)
    
    # Display statistics cards
    col1, col2, col3, col4 = st.columns(4)
    
    with col1:
        st.metric("Total Logins", stats.get("total_logins", 0))
    
    with col2:
        st.metric("Successful", stats.get("successful_logins", 0))
    
    with col3:
        st.metric("Failed", stats.get("failed_logins", 0))
    
    with col4:
        st.metric("High Risk", stats.get("high_risk_count", 0))
    
    st.markdown("---")
    
    # Risk level distribution
    col1, col2 = st.columns(2)
    
    with col1:
        st.subheader("Risk Level Distribution")
        risk_data = {
            "Normal": stats.get("normal_count", 0),
            "Suspicious": stats.get("suspicious_count", 0),
            "High Risk": stats.get("high_risk_count", 0)
        }
        
        fig_risk = px.pie(
            values=list(risk_data.values()),
            names=list(risk_data.keys()),
            color_discrete_map={
                "Normal": "green",
                "Suspicious": "orange",
                "High Risk": "red"
            }
        )
        st.plotly_chart(fig_risk, use_container_width=True)
    
    with col2:
        st.subheader("Success Rate")
        total = stats.get("total_logins", 1)
        success_rate = (stats.get("successful_logins", 0) / total) * 100 if total > 0 else 0
        
        fig_success = go.Figure(go.Indicator(
            mode="gauge+number",
            value=success_rate,
            title={"text": "Success Rate (%)"},
            gauge={
                "axis": {"range": [0, 100]},
                "bar": {"color": "darkblue"},
                "steps": [
                    {"range": [0, 50], "color": "lightgray"},
                    {"range": [50, 80], "color": "gray"},
                    {"range": [80, 100], "color": "lightgreen"}
                ],
                "threshold": {
                    "line": {"color": "red", "width": 4},
                    "thickness": 0.75,
                    "value": 90
                }
            }
        ))
        st.plotly_chart(fig_success, use_container_width=True)
    
    st.markdown("---")
    
    # Get recent login logs
    logs = get_login_logs(token, skip=0, limit=50)
    
    if logs:
        df = pd.DataFrame(logs)
        
        # Convert timestamp
        df["created_at"] = pd.to_datetime(df["created_at"])
        
        st.subheader("Recent Login Attempts")
        
        # Filters
        col1, col2 = st.columns(2)
        with col1:
            risk_filter = st.selectbox(
                "Filter by Risk Level",
                ["All", "normal", "suspicious", "high_risk"]
            )
        with col2:
            success_filter = st.selectbox(
                "Filter by Status",
                ["All", "Success", "Failed"]
            )
        
        # Apply filters
        if risk_filter != "All":
            df = df[df["risk_level"] == risk_filter]
        
        if success_filter == "Success":
            df = df[df["success"] == True]
        elif success_filter == "Failed":
            df = df[df["success"] == False]
        
        # Display logs table
        display_columns = [
            "created_at",
            "email",
            "ip_address",
            "country",
            "browser",
            "success",
            "risk_level",
            "anomaly_score"
        ]
        
        # Add email from user (would need to join in real implementation)
        df_display = df[[
            "created_at",
            "ip_address",
            "country",
            "browser",
            "success",
            "risk_level",
            "anomaly_score"
        ]].copy()
        
        df_display["created_at"] = df_display["created_at"].dt.strftime("%Y-%m-%d %H:%M:%S")
        df_display["success"] = df_display["success"].apply(lambda x: "✅" if x else "❌")
        
        # Color code risk levels
        def color_risk(val):
            if val == "high_risk":
                return "background-color: #ffcccc"
            elif val == "suspicious":
                return "background-color: #fff3cd"
            return ""
        
        styled_df = df_display.style.applymap(
            color_risk,
            subset=["risk_level"]
        )
        
        st.dataframe(styled_df, use_container_width=True)
        
        # Anomaly timeline
        st.subheader("Anomaly Timeline")
        
        df_timeline = df.copy()
        df_timeline = df_timeline.sort_values("created_at")
        
        fig_timeline = px.scatter(
            df_timeline,
            x="created_at",
            y="anomaly_score",
            color="risk_level",
            color_discrete_map={
                "normal": "green",
                "suspicious": "orange",
                "high_risk": "red"
            },
            hover_data=["ip_address", "country", "browser"],
            title="Anomaly Scores Over Time"
        )
        fig_timeline.update_layout(yaxis_title="Anomaly Score")
        st.plotly_chart(fig_timeline, use_container_width=True)
        
        # Top IPs
        st.subheader("Top IP Addresses")
        
        ip_counts = df["ip_address"].value_counts().head(10)
        fig_ips = px.bar(
            x=ip_counts.values,
            y=ip_counts.index,
            orientation="h",
            title="Top 10 IP Addresses by Login Count"
        )
        fig_ips.update_layout(xaxis_title="Count", yaxis_title="IP Address")
        st.plotly_chart(fig_ips, use_container_width=True)
        
        # Top Countries
        st.subheader("Top Countries")
        
        country_counts = df["country"].value_counts().head(10)
        fig_countries = px.bar(
            x=country_counts.values,
            y=country_counts.index,
            orientation="h",
            title="Top 10 Countries by Login Count"
        )
        fig_countries.update_layout(xaxis_title="Count", yaxis_title="Country")
        st.plotly_chart(fig_countries, use_container_width=True)
        
        # ML Statistics
        st.subheader("ML Model Statistics")
        
        col1, col2 = st.columns(2)
        
        with col1:
            st.metric(
                "Average Anomaly Score",
                f"{df['anomaly_score'].mean():.3f}" if not df.empty else "N/A"
            )
        
        with col2:
            st.metric(
                "Max Anomaly Score",
                f"{df['anomaly_score'].max():.3f}" if not df.empty else "N/A"
            )
        
        # Rule flags statistics
        st.subheader("Rule Flags Triggered")
        
        rule_flags = [
            "flag_impossible_travel",
            "flag_new_device",
            "flag_brute_force",
            "flag_multiple_failed",
            "flag_different_country"
        ]
        
        flag_counts = {flag: df[flag].sum() for flag in rule_flags if flag in df.columns}
        
        fig_flags = px.bar(
            x=list(flag_counts.keys()),
            y=list(flag_counts.values()),
            title="Security Rule Flags Triggered"
        )
        fig_flags.update_layout(xaxis_title="Rule", yaxis_title="Count")
        st.plotly_chart(fig_flags, use_container_width=True)
    
    else:
        st.info("No login logs available yet")


if __name__ == "__main__":
    main()
