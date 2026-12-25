from modules.analyzer import analyze_email

from modules.gmail_connector import (
    authenticate_gmail,
    get_gmail_profile,
    get_emails,
    get_email_details,
    get_gmail_history_id,
    get_new_inbox_messages,
    is_history_id_expired,
    validate_gmail_connection
)

import json
import os
import html
import math
import tempfile
import textwrap

import streamlit as st
import streamlit.components.v1 as components
import pandas as pd
import plotly.express as px

from datetime import datetime

from modules.analyzer import analyze_email
from modules.report_generator import generate_report

from modules.database import (
    initialize_database,
    save_investigation,
    generate_next_report_id,
    get_all_investigations,
    save_gmail_investigation,
    is_gmail_message_processed,
    set_gmail_monitoring_setting,
    get_gmail_monitoring_setting,
    get_gmail_monitoring_analytics,
    get_gmail_duplicate_count,
    increment_gmail_duplicate_count,
    start_gmail_monitoring_scan,
    complete_gmail_monitoring_scan,
    get_gmail_monitoring_scan_history,
    get_gmail_monitoring_scan_statistics
)


# =========================================================
# AURELIA — CYBERSECURITY INTELLIGENCE SUITE
# =========================================================

st.set_page_config(
    page_title="AURELIA | Cybersecurity Intelligence",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# =========================================================
# DATABASE INITIALIZATION
# =========================================================

initialize_database()

if "analysis_history" not in st.session_state:
    st.session_state.analysis_history = get_all_investigations()


def generate_report_id():
    return generate_next_report_id()


# =========================================================
# THEME MANAGEMENT
# =========================================================

SETTINGS_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "aurelia_settings.json"
)


def load_saved_theme():

    try:
        with open(SETTINGS_PATH, "r", encoding="utf-8") as file:
            settings = json.load(file)

        saved_theme = settings.get("theme", "dark")

        if saved_theme in ["dark", "light"]:
            return saved_theme

        return "dark"

    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return "dark"


def save_theme(theme):

    settings = {}

    try:
        if os.path.exists(SETTINGS_PATH):

            with open(SETTINGS_PATH, "r", encoding="utf-8") as file:
                settings = json.load(file)

            if not isinstance(settings, dict):
                settings = {}

    except (json.JSONDecodeError, OSError):
        settings = {}

    settings["theme"] = theme

    with open(SETTINGS_PATH, "w", encoding="utf-8") as file:
        json.dump(settings, file, indent=4)


if "theme" not in st.session_state:
    st.session_state.theme = load_saved_theme()


def load_css():

    with open("assets/styles.css", "r", encoding="utf-8") as file:
        css = file.read()

    theme = st.session_state.theme

    if theme == "dark":

        theme_variables = """
        --background: #080E1A;
        --surface: #101A2B;
        --surface-hover: #19263B;
        --text-primary: #EAF2FF;
        --text-secondary: #91A1B8;
        --accent: #35D6E8;
        --accent-secondary: #9875F5;
        --border: #23334B;
        --success: #43D9A3;
        --warning: #F5BC62;
        --danger: #FF6B83;
        --glow: rgba(53, 214, 232, 0.12);
        --shadow: 0 12px 35px rgba(0, 0, 0, 0.22);
        --input-bg: #111D30;
        """

    else:

        theme_variables = """
        --background: #F3F7FC;
        --surface: #FFFFFF;
        --surface-hover: #EDF4FB;
        --text-primary: #17253B;
        --text-secondary: #687A91;
        --accent: #089FB7;
        --accent-secondary: #7957D5;
        --border: #DCE6F0;
        --success: #159D72;
        --warning: #C58A25;
        --danger: #DB526C;
        --glow: rgba(8, 159, 183, 0.08);
        --shadow: 0 10px 30px rgba(30, 55, 85, 0.07);
        --input-bg: #FFFFFF;
        """

    themed_css = f"""
    <style>

    {css}

    .stApp {{
        {theme_variables}
    }}

    [data-testid="stSidebar"] {{
        {theme_variables}
    }}

    </style>
    """

    st.markdown(
        themed_css,
        unsafe_allow_html=True
    )


load_css()


# =========================================================
# THEME-SPECIFIC COLOURS
# =========================================================

current_theme = st.session_state.get("theme", "dark")

if current_theme == "dark":

    text_color = "#EAF2FF"
    secondary_color = "#91A1B8"
    muted_color = "#91A1B8"
    card_bg = "#101A2B"
    border_color = "#23334B"
    accent_color = "#35D6E8"
    purple_color = "#9875F5"
    grid_color = "rgba(145,161,184,0.15)"

else:

    text_color = "#17253B"
    secondary_color = "#687A91"
    muted_color = "#687A91"
    card_bg = "#FFFFFF"
    border_color = "#DCE6F0"
    accent_color = "#089FB7"
    purple_color = "#7957D5"
    grid_color = "rgba(23,37,59,0.12)"



# =========================================================
# SIDEBAR — AURELIA NAVIGATION
# =========================================================

with st.sidebar:

    st.markdown(
        """
        <div class="sidebar-brand">
            <div class="sidebar-brand-icon">A</div>
            <div>
                <div class="sidebar-brand-name">AURELIA</div>
                <div class="sidebar-brand-subtitle">
                    CYBER INTELLIGENCE
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="sidebar-section-label">WORKSPACE</div>',
        unsafe_allow_html=True
    )

    page_icons = {
        "Overview": "◈",
        "Email Analysis": "⌕",
        "Gmail Integration": "✉",
        "Threat Analytics": "⌁",
        "Investigation Reports": "▤"
    }

    page = st.radio(
        "Navigation",
        [
            "Overview",
            "Email Analysis",
            "Gmail Integration",
            "Threat Analytics",
            "Investigation Reports"
        ],
        format_func=lambda item: f"{page_icons[item]}    {item}",
        label_visibility="collapsed"
    )

    st.markdown(
        '<div class="sidebar-bottom-spacer"></div>',
        unsafe_allow_html=True
    )

    st.divider()

    st.markdown(
        '<div class="sidebar-section-label">PREFERENCES</div>',
        unsafe_allow_html=True
    )

    selected_theme = st.selectbox(
        "Interface Theme",
        ["Dark", "Light"],
        index=0 if st.session_state.theme == "dark" else 1
    )

    new_theme = selected_theme.lower()

    if new_theme != st.session_state.theme:

        st.session_state.theme = new_theme

        save_theme(new_theme)

        st.rerun()

    st.markdown(
        """
        <div class="sidebar-footer">
            <div class="sidebar-footer-dot"></div>
            SYSTEM OPERATIONAL
            <div class="sidebar-version">AURELIA / V2.0</div>
        </div>
        """,
        unsafe_allow_html=True
    )



# =========================================================
# PAGE 1 — OVERVIEW
# =========================================================

if page == "Overview":

    history = st.session_state.analysis_history

    total_reports = len(history)

    high_count = sum(
        1 for item in history
        if item["risk"] == "High"
    )

    medium_count = sum(
        1 for item in history
        if item["risk"] == "Medium"
    )

    low_count = sum(
        1 for item in history
        if item["risk"] == "Low"
    )

    all_indicators = [
        indicator
        for investigation in history
        for indicator in investigation.get("indicators", [])
    ]

    total_indicators = len(all_indicators)

    high_severity_count = sum(
        1 for indicator in all_indicators
        if indicator.get("severity", "").lower() == "high"
    )

    medium_severity_count = sum(
        1 for indicator in all_indicators
        if indicator.get("severity", "").lower() == "medium"
    )

    category_frequency = {}

    for indicator in all_indicators:

        category = indicator.get("category", "Unclassified")

        category_frequency[category] = (
            category_frequency.get(category, 0) + 1
        )

    most_common_category = (
        max(category_frequency, key=category_frequency.get)
        if category_frequency
        else "—"
    )

    average_indicators = (
        total_indicators / total_reports
        if total_reports > 0
        else 0
    )

    # -----------------------------------------
    # OVERVIEW HOLOGRAPHIC DESIGN SYSTEM
    # -----------------------------------------

    st.html("""
    <style>

    /* =========================================
       OVERVIEW — GLOBAL HOLOGRAPHIC EFFECTS
    ========================================= */

    .overview-kpi {
        position: relative;
        overflow: hidden;
        min-height: 155px;
        padding: 21px;
        border-radius: 15px;

        background:
            linear-gradient(
                135deg,
                rgba(15, 34, 57, 0.94),
                rgba(8, 18, 36, 0.88),
                rgba(25, 20, 54, 0.82)
            );

        border: 1px solid var(--kpi-color);

        box-shadow:
            0 0 9px var(--kpi-glow),
            0 0 22px var(--kpi-glow),
            0 0 42px var(--kpi-glow-soft),
            inset 0 0 20px var(--kpi-glow-soft);

        transition:
            transform 0.3s ease,
            box-shadow 0.3s ease,
            border-color 0.3s ease;
    }

    .overview-kpi::before {
        content: "";
        position: absolute;
        top: -80%;
        left: -70%;
        width: 65%;
        height: 260%;

        background: linear-gradient(
            90deg,
            transparent,
            rgba(255,255,255,0.09),
            transparent
        );

        transform: rotate(25deg);
        transition: left 0.7s ease;
        pointer-events: none;
    }

    .overview-kpi:hover::before {
        left: 130%;
    }

    .overview-kpi:hover {
        transform: translateY(-6px) scale(1.015);

        box-shadow:
            0 0 13px var(--kpi-glow),
            0 0 30px var(--kpi-glow),
            0 0 58px var(--kpi-glow-soft),
            inset 0 0 25px var(--kpi-glow-soft);
    }

    .overview-kpi::after {
        content: "";
        position: absolute;
        inset: 0;
        border-radius: 15px;
        background:
            linear-gradient(
                135deg,
                rgba(255,255,255,0.045),
                transparent 40%,
                rgba(255,255,255,0.015)
            );
        pointer-events: none;
    }

    .kpi-top {
        display: flex;
        justify-content: space-between;
        align-items: center;
        position: relative;
        z-index: 2;
    }

    .kpi-label {
        font-family: 'DM Mono', monospace;
        font-size: 10px;
        letter-spacing: 1.4px;
        color: #B8C9DF;
    }

    .kpi-symbol {
        font-size: 23px;
        font-weight: 700;
        color: var(--kpi-color);
        text-shadow:
            0 0 8px var(--kpi-color),
            0 0 18px var(--kpi-color),
            0 0 30px var(--kpi-color);
    }

    .kpi-value {
        position: relative;
        z-index: 2;
        font-family: 'Space Grotesk', sans-serif;
        font-size: 37px;
        font-weight: 700;
        margin-top: 17px;
        color: var(--kpi-color);
        text-shadow:
            0 0 8px var(--kpi-color),
            0 0 18px var(--kpi-glow),
            0 0 32px var(--kpi-glow);
    }

    .kpi-description {
        position: relative;
        z-index: 2;
        color: #A8B9CE;
        font-size: 11px;
        margin-top: 3px;
    }

    .kpi-bottom-glow {
        position: absolute;
        bottom: 0;
        left: 0;
        height: 3px;
        width: 100%;
        background: var(--kpi-color);
        box-shadow:
            0 0 8px var(--kpi-color),
            0 0 18px var(--kpi-color),
            0 0 30px var(--kpi-color);
    }

    /* =========================================
       OVERVIEW — SECTION LABELS
    ========================================= */

    .overview-section-label {
        font-family: 'DM Mono', monospace;
        font-size: 10px;
        letter-spacing: 2px;
        color: #35D6E8;
        text-shadow:
            0 0 8px rgba(53,214,232,0.7),
            0 0 18px rgba(53,214,232,0.3);
        border-left: 3px solid #35D6E8;
        padding: 5px 0 5px 11px;
        margin-bottom: 12px;
    }

    /* =========================================
       OVERVIEW — SYSTEM STATUS
    ========================================= */

    .overview-system-status {
        padding: 15px;
        border: 1px solid rgba(67,217,163,0.65);
        border-radius: 12px;

        background:
            linear-gradient(
                135deg,
                rgba(18,70,69,0.55),
                rgba(8,27,43,0.85)
            );

        text-align: center;

        box-shadow:
            0 0 10px rgba(67,217,163,0.25),
            0 0 24px rgba(67,217,163,0.12),
            inset 0 0 15px rgba(67,217,163,0.07);
    }

    .overview-online {
        color: #43E6B0;
        font-family: 'DM Mono', monospace;
        font-size: 10px;
        letter-spacing: 1.2px;
        text-shadow:
            0 0 8px #43E6B0,
            0 0 17px rgba(67,230,176,0.65);
    }

    /* =========================================
       OVERVIEW — PROGRESS BARS
    ========================================= */

    [data-testid="stProgress"] > div {
        background: rgba(100,130,160,0.13);
        border-radius: 20px;
        overflow: hidden;
        box-shadow: inset 0 0 7px rgba(0,0,0,0.3);
    }

    [data-testid="stProgress"] > div > div {
        border-radius: 20px;
        box-shadow:
            0 0 8px rgba(53,214,232,0.8),
            0 0 17px rgba(53,214,232,0.45);
    }

    /* =========================================
       OVERVIEW — METRIC GLOW
    ========================================= */

    [data-testid="stMetric"] {
        transition:
            transform 0.25s ease,
            box-shadow 0.25s ease;
    }

    [data-testid="stMetric"]:hover {
        transform: translateY(-3px);
        box-shadow:
            0 0 12px rgba(53,214,232,0.2),
            0 0 25px rgba(53,214,232,0.08);
    }

    /* =========================================
       OVERVIEW — ANALYTICS CONTAINERS
    ========================================= */

    [data-testid="stVerticalBlockBorderWrapper"] {
        border-color: rgba(53,214,232,0.32) !important;
        box-shadow:
            0 0 10px rgba(53,214,232,0.08),
            inset 0 0 16px rgba(53,214,232,0.025);
        transition:
            border-color 0.25s ease,
            box-shadow 0.25s ease;
    }

    [data-testid="stVerticalBlockBorderWrapper"]:hover {
        border-color: rgba(53,214,232,0.65) !important;
        box-shadow:
            0 0 12px rgba(53,214,232,0.15),
            0 0 25px rgba(53,214,232,0.08),
            inset 0 0 18px rgba(53,214,232,0.035);
    }

    /* =========================================
       OVERVIEW — INVESTIGATION TABLE
    ========================================= */

    [data-testid="stDataFrame"] {
        border: 1px solid rgba(53,214,232,0.3);
        border-radius: 11px;
        overflow: hidden;
        box-shadow:
            0 0 12px rgba(53,214,232,0.09),
            inset 0 0 12px rgba(53,214,232,0.025);
    }

    /* =========================================
       LIGHT THEME ADJUSTMENTS
    ========================================= */

    [data-theme="light"] .overview-kpi {
        background:
            linear-gradient(
                135deg,
                rgba(255,255,255,0.97),
                rgba(229,244,250,0.95),
                rgba(239,235,255,0.92)
            );
    }

    [data-theme="light"] .kpi-label,
    [data-theme="light"] .kpi-description {
        color: #52677F;
    }

    [data-theme="light"] .overview-system-status {
        background:
            linear-gradient(
                135deg,
                rgba(222,255,242,0.95),
                rgba(232,249,255,0.95)
            );
    }

    [data-theme="light"] .overview-online {
        color: #078B65;
        text-shadow: 0 0 8px rgba(7,139,101,0.3);
    }

    /* =========================================
       ACCESSIBILITY
    ========================================= */

    @media (prefers-reduced-motion: reduce) {
        .overview-kpi,
        .overview-kpi::before,
        [data-testid="stMetric"],
        [data-testid="stVerticalBlockBorderWrapper"] {
            transition: none !important;
            transform: none !important;
        }
    }

    </style>
    """)

    # -----------------------------------------
    # DASHBOARD HEADER
    # -----------------------------------------

    header_col1, header_col2 = st.columns(
        [3, 1],
        vertical_alignment="center"
    )

    with header_col1:

        st.html("""
        <div style="margin-bottom:8px;">

            <div style="
                font-family:'DM Mono',monospace;
                font-size:10px;
                letter-spacing:2.5px;
                color:#35D6E8;
                margin-bottom:10px;
                text-shadow:
                    0 0 8px #35D6E8,
                    0 0 18px rgba(53,214,232,0.5);
            ">
                AURELIA / COMMAND CENTER
            </div>

            <div style="
                font-family:'Space Grotesk',sans-serif;
                font-size:36px;
                font-weight:700;
                line-height:1.2;
                color:var(--text-primary);
                text-shadow:
                    0 0 12px rgba(53,214,232,0.16);
            ">
                Security Overview
            </div>

            <div style="
                font-size:14px;
                color:var(--text-secondary);
                margin-top:9px;
            ">
                Your cybersecurity intelligence at a glance.
                Monitor investigations and identify emerging threats.
            </div>

        </div>
        """)

    with header_col2:

        st.html("""
        <div class="overview-system-status">

            <div class="overview-online">
                ● SYSTEM ONLINE
            </div>

            <div style="
                color:var(--text-secondary);
                font-family:'DM Mono',monospace;
                font-size:10px;
                margin-top:7px;
                letter-spacing:1px;
            ">
                AURELIA / V2.0
            </div>

        </div>
        """)

    st.markdown(
        "<div style='height:18px;'></div>",
        unsafe_allow_html=True
    )

    # -----------------------------------------
    # SECURITY SNAPSHOT
    # -----------------------------------------

    st.markdown(
        '<div class="overview-section-label">SECURITY SNAPSHOT</div>',
        unsafe_allow_html=True
    )

    metric_col1, metric_col2, metric_col3 = st.columns(3, gap="medium")

    metric_cards = [
        (
            metric_col1,
            "TOTAL INVESTIGATIONS",
            total_reports,
            "Saved security analyses",
            accent_color,
            "◈",
            "rgba(53,214,232,0.75)",
            "rgba(53,214,232,0.20)"
        ),
        (
            metric_col2,
            "SUSPICIOUS INDICATORS",
            total_indicators,
            "Detected across investigations",
            purple_color,
            "⌁",
            "rgba(177,140,255,0.75)",
            "rgba(177,140,255,0.20)"
        ),
        (
            metric_col3,
            "HIGH-RISK REPORTS",
            high_count,
            "Require closer examination",
            "#FF6B83",
            "!",
            "rgba(255,107,131,0.8)",
            "rgba(255,107,131,0.22)"
        )
    ]

    for column, label, value, description, color, symbol, glow, soft_glow in metric_cards:

        with column:

            st.html(f"""
            <div class="overview-kpi" style="
                --kpi-color:{color};
                --kpi-glow:{glow};
                --kpi-glow-soft:{soft_glow};
            ">

                <div class="kpi-top">

                    <div class="kpi-label">
                        {label}
                    </div>

                    <div class="kpi-symbol">
                        {symbol}
                    </div>

                </div>

                <div class="kpi-value">
                    {value}
                </div>

                <div class="kpi-description">
                    {description}
                </div>

                <div class="kpi-bottom-glow"></div>

            </div>
            """)

    # -----------------------------------------
    # RISK INTELLIGENCE + SEVERITY
    # -----------------------------------------

    st.markdown(
        "<div style='height:25px;'></div>",
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="overview-section-label">RISK INTELLIGENCE</div>',
        unsafe_allow_html=True
    )

    risk_col, severity_col = st.columns(2, gap="large")

    with risk_col:

        with st.container(border=True):

            st.markdown("### Risk Classification")

            st.caption(
                "Distribution of saved investigation reports."
            )

            if total_reports > 0:

                risk_breakdown = [
                    (
                        "High Risk",
                        high_count,
                        (high_count / total_reports) * 100
                    ),
                    (
                        "Medium Risk",
                        medium_count,
                        (medium_count / total_reports) * 100
                    ),
                    (
                        "Low Risk",
                        low_count,
                        (low_count / total_reports) * 100
                    )
                ]

                risk_colors = {
                    "High Risk": "#FF6B83",
                    "Medium Risk": "#F5BC62",
                    "Low Risk": "#43D9A3"
                }

                for label, count, percentage in risk_breakdown:

                    label_col, value_col = st.columns([3, 1])

                    with label_col:

                        st.markdown(
                            f"""
                            <div style="
                                font-weight:600;
                                color:{risk_colors[label]};
                                text-shadow:
                                    0 0 8px {risk_colors[label]}80;
                            ">
                                {label}
                            </div>
                            """,
                            unsafe_allow_html=True
                        )

                    with value_col:

                        st.markdown(
                            textwrap.dedent(f"""
                                <div style="
                                    text-align:right;
                                    color:{risk_colors[label]};
                                    font-family:'DM Mono',monospace;
                                    text-shadow:
                                        0 0 8px {risk_colors[label]}80;
                                ">
                                    <b>{percentage:.1f}%</b>
                                </div>
                            """),
                            unsafe_allow_html=True
                        )

                    st.progress(
                        percentage / 100,
                        text=f"{count} investigations"
                    )

            else:

                st.info(
                    "Risk classification will appear after your first investigation."
                )

    with severity_col:

        with st.container(border=True):

            st.markdown("### Threat Severity Summary")

            st.caption(
                "Severity and frequency of detected indicators."
            )

            severity_metric_col1, severity_metric_col2 = st.columns(2)

            with severity_metric_col1:

                st.html(f"""
                <div style="
                    padding:12px;
                    border:1px solid rgba(255,107,131,0.55);
                    border-radius:11px;
                    background:rgba(255,107,131,0.07);
                    box-shadow:
                        0 0 12px rgba(255,107,131,0.15),
                        inset 0 0 12px rgba(255,107,131,0.04);
                ">

                    <div style="
                        font-family:'DM Mono',monospace;
                        font-size:10px;
                        color:#FF9BAE;
                        letter-spacing:1px;
                    ">
                        HIGH SEVERITY
                    </div>

                    <div style="
                        font-family:'Space Grotesk',sans-serif;
                        font-size:30px;
                        font-weight:700;
                        color:#FF6B83;
                        margin-top:7px;
                        text-shadow:
                            0 0 10px #FF6B83,
                            0 0 22px rgba(255,107,131,0.65);
                    ">
                        {high_severity_count}
                    </div>

                </div>
                """)

            with severity_metric_col2:

                st.html(f"""
                <div style="
                    padding:12px;
                    border:1px solid rgba(177,140,255,0.55);
                    border-radius:11px;
                    background:rgba(177,140,255,0.07);
                    box-shadow:
                        0 0 12px rgba(177,140,255,0.15),
                        inset 0 0 12px rgba(177,140,255,0.04);
                ">

                    <div style="
                        font-family:'DM Mono',monospace;
                        font-size:10px;
                        color:#C8B1FF;
                        letter-spacing:1px;
                    ">
                        MEDIUM SEVERITY
                    </div>

                    <div style="
                        font-family:'Space Grotesk',sans-serif;
                        font-size:30px;
                        font-weight:700;
                        color:#B18CFF;
                        margin-top:7px;
                        text-shadow:
                            0 0 10px #B18CFF,
                            0 0 22px rgba(177,140,255,0.65);
                    ">
                        {medium_severity_count}
                    </div>

                </div>
                """)

            st.markdown(
                "<div style='height:15px;'></div>",
                unsafe_allow_html=True
            )

            st.divider()

            st.markdown(
                textwrap.dedent(f"""
                    <div style="
                        font-size:10px;
                        font-family:'DM Mono',monospace;
                        letter-spacing:1.3px;
                        color:var(--text-secondary);
                    ">
                        MOST FREQUENT CATEGORY
                    </div>

                    <div style="
                        font-size:21px;
                        font-family:'Space Grotesk',sans-serif;
                        font-weight:600;
                        color:{purple_color};
                        margin-top:8px;
                        margin-bottom:15px;
                        text-shadow:
                            0 0 9px {purple_color},
                            0 0 20px {purple_color}70;
                    ">
                        {html.escape(str(most_common_category))}
                    </div>
                """),
                unsafe_allow_html=True
            )

            st.metric(
                "Average Indicators / Report",
                f"{average_indicators:.1f}"
            )

    # -----------------------------------------
    # THREAT MONITORING CHARTS
    # -----------------------------------------

    st.markdown(
        "<div style='height:25px;'></div>",
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="overview-section-label">THREAT MONITORING</div>',
        unsafe_allow_html=True
    )

    chart_col1, chart_col2 = st.columns(2, gap="large")

    # -----------------------------------------
    # HOLOGRAPHIC NEON DONUT
    # -----------------------------------------

    with chart_col1:

        with st.container(border=True):

            st.markdown("### Risk Distribution")

            st.caption(
                "Visual breakdown of investigation risk classifications."
            )

            donut_values = [
                low_count,
                medium_count,
                high_count
            ]

            donut_labels = [
                "LOW RISK",
                "MEDIUM RISK",
                "HIGH RISK"
            ]

            donut_colors = [
                ("#43D9A3", "#35D6E8"),
                ("#F5BC62", "#FF9B71"),
                ("#FF6B83", "#B66CFF")
            ]

            total_donut = sum(donut_values)

            if total_donut > 0:

                center_x = 150
                center_y = 150
                radius = 92
                stroke_width = 27
                circumference = 2 * math.pi * radius

                svg_segments = ""
                offset = 0

                for value, label, colors in zip(
                    donut_values,
                    donut_labels,
                    donut_colors
                ):

                    if value <= 0:
                        continue

                    percentage = value / total_donut
                    segment_length = percentage * circumference

                    start_offset = -offset

                    gradient_id = label.lower().replace(" ", "")

                    svg_segments += f"""
                    <defs>
                        <linearGradient id="{gradient_id}"
                            x1="0%" y1="0%" x2="100%" y2="100%">
                            <stop offset="0%"
                                stop-color="{colors[0]}"
                                stop-opacity="0.55"/>
                            <stop offset="50%"
                                stop-color="{colors[1]}"
                                stop-opacity="0.95"/>
                            <stop offset="100%"
                                stop-color="{colors[0]}"
                                stop-opacity="0.65"/>
                        </linearGradient>
                    </defs>

                    <circle
                        cx="{center_x}"
                        cy="{center_y}"
                        r="{radius}"
                        fill="none"
                        stroke="{colors[0]}"
                        stroke-width="{stroke_width + 17}"
                        stroke-linecap="round"
                        stroke-dasharray="{segment_length} {circumference}"
                        stroke-dashoffset="{start_offset}"
                        opacity="0.28"
                        filter="url(#neonBlur)"
                    />

                    <circle
                        cx="{center_x}"
                        cy="{center_y}"
                        r="{radius}"
                        fill="none"
                        stroke="url(#{gradient_id})"
                        stroke-width="{stroke_width}"
                        stroke-linecap="round"
                        stroke-dasharray="{segment_length} {circumference}"
                        stroke-dashoffset="{start_offset}"
                        opacity="0.95"
                    />

                    <circle
                        cx="{center_x}"
                        cy="{center_y}"
                        r="{radius}"
                        fill="none"
                        stroke="{colors[1]}"
                        stroke-width="2"
                        stroke-dasharray="{segment_length} {circumference}"
                        stroke-dashoffset="{start_offset}"
                        opacity="0.95"
                    />
                    """

                    offset += segment_length

                donut_svg = f"""
                <div style="
                    display:flex;
                    justify-content:center;
                    align-items:center;
                    width:100%;
                    padding:12px 0 20px 0;
                ">

                <svg viewBox="0 0 300 300"
                    width="100%"
                    style="max-width:340px; overflow:visible;">

                    <defs>
                        <filter id="neonBlur"
                            x="-80%" y="-80%"
                            width="260%" height="260%">
                            <feGaussianBlur stdDeviation="10"/>
                        </filter>

                        <radialGradient id="centerGlass">
                            <stop offset="0%"
                                stop-color="#35D6E8"
                                stop-opacity="0.20"/>
                            <stop offset="55%"
                                stop-color="#9875F5"
                                stop-opacity="0.08"/>
                            <stop offset="100%"
                                stop-color="#35D6E8"
                                stop-opacity="0.015"/>
                        </radialGradient>
                    </defs>

                    <circle
                        cx="150" cy="150" r="92"
                        fill="none"
                        stroke="rgba(120,150,190,0.10)"
                        stroke-width="27"
                    />

                    {svg_segments}

                    <circle
                        cx="150" cy="150" r="72"
                        fill="url(#centerGlass)"
                        stroke="rgba(53,214,232,0.55)"
                        stroke-width="1.5"
                    />

                    <circle
                        cx="150" cy="150" r="76"
                        fill="none"
                        stroke="rgba(53,214,232,0.20)"
                        stroke-width="1"
                        stroke-dasharray="3 7"
                    />

                    <text
                        x="150" y="145"
                        text-anchor="middle"
                        fill="{text_color}"
                        font-size="31"
                        font-weight="700"
                        font-family="Space Grotesk, sans-serif"
                        style="filter:drop-shadow(0 0 8px rgba(53,214,232,0.65));"
                    >{total_reports}</text>

                    <text
                        x="150" y="166"
                        text-anchor="middle"
                        fill="{secondary_color}"
                        font-size="9"
                        letter-spacing="3"
                        font-family="DM Mono, monospace"
                    >REPORTS</text>

                </svg>
                </div>
                """

                components.html(
                    donut_svg,
                    height=360,
                    scrolling=False
                )

            else:

                st.info(
                    "No investigation data available yet."
                )

    # -----------------------------------------
    # SEVEN-DAY ACTIVITY CHART
    # -----------------------------------------

    with chart_col2:

        with st.container(border=True):

            st.markdown("### Analysis Activity")

            st.caption(
                "Investigation activity across the last seven days."
            )

            if history:

                activity_data = pd.DataFrame(history)

                activity_data["timestamp"] = pd.to_datetime(
                    activity_data["timestamp"]
                )

                today = pd.Timestamp.now().normalize()

                last_seven_days = pd.date_range(
                    end=today,
                    periods=7,
                    freq="D"
                )

                activity_data["date"] = (
                    activity_data["timestamp"].dt.normalize()
                )

                daily_counts = (
                    activity_data.groupby("date")
                    .size()
                    .reindex(last_seven_days, fill_value=0)
                    .rename("Analyses")
                    .reset_index()
                )

                daily_counts.columns = [
                    "Date",
                    "Analyses"
                ]

                daily_counts["Date"] = (
                    daily_counts["Date"].dt.strftime("%d %b")
                )

                fig_bar = px.bar(
                    daily_counts,
                    x="Date",
                    y="Analyses",
                    text="Analyses"
                )

                fig_bar.update_traces(
                    marker=dict(
                        color=[
                            "#35D6E8" if value > 0 else "rgba(53,214,232,0.15)"
                            for value in daily_counts["Analyses"]
                        ],
                        line=dict(
                            color="#B18CFF",
                            width=1.5
                        ),
                        opacity=0.95
                    ),
                    textposition="outside",
                    textfont=dict(
                        family="DM Mono, monospace",
                        size=11,
                        color=text_color
                    ),
                    hovertemplate=(
                        "<b>%{x}</b><br>"
                        "Analyses: %{y}"
                        "<extra></extra>"
                    )
                )

                fig_bar.update_layout(
                    paper_bgcolor="rgba(0,0,0,0)",
                    plot_bgcolor="rgba(0,0,0,0)",
                    font=dict(
                        family="Inter, sans-serif",
                        color=text_color,
                        size=11
                    ),
                    xaxis=dict(
                        showgrid=False,
                        color=secondary_color,
                        linecolor="rgba(53,214,232,0.3)"
                    ),
                    yaxis=dict(
                        showgrid=True,
                        gridcolor=grid_color,
                        color=secondary_color,
                        rangemode="tozero",
                        dtick=1,
                        zeroline=False
                    ),
                    margin=dict(
                        t=25,
                        b=30,
                        l=30,
                        r=10
                    ),
                    height=320,
                    bargap=0.42
                )

                st.plotly_chart(
                    fig_bar,
                    use_container_width=True
                )

            else:

                st.info(
                    "Activity data will appear after your first investigation."
                )

    # -----------------------------------------
    # RECENT INVESTIGATIONS
    # -----------------------------------------

    st.markdown(
        "<div style='height:25px;'></div>",
        unsafe_allow_html=True
    )

    st.markdown(
        '<div class="overview-section-label">INVESTIGATION LOG</div>',
        unsafe_allow_html=True
    )

    with st.container(border=True):

        st.markdown("### Recent Investigations")

        st.caption(
            "A quick overview of your latest saved security analyses."
        )

        if history:

            recent_reports = sorted(
                history,
                key=lambda item: pd.to_datetime(item["timestamp"]),
                reverse=True
            )[:5]

            investigation_data = pd.DataFrame([
                {
                    "Report Reference": item["report_id"],
                    "Risk Classification": item["risk"],
                    "Indicators": item["total_indicators"],
                    "Date & Time": pd.to_datetime(
                        item["timestamp"]
                    ).strftime("%d %b %Y, %H:%M"),
                    "Status": "Completed"
                }
                for item in recent_reports
            ])

            st.dataframe(
                investigation_data,
                use_container_width=True,
                hide_index=True
            )

            st.caption(
                "Displaying the five most recent saved investigations."
            )

        else:

            st.info(
                "No investigations recorded yet. "
                "Your recent investigation records will appear here."
            )




elif page == "Email Analysis":

    # =========================================
    # THEME CONFIGURATION
    # =========================================

    current_theme = st.session_state.get("theme", "dark")

    if current_theme == "dark":
        text_color = "#EAF2FF"
        muted_color = "#91A1B8"
        card_bg = "#101A2B"
        border_color = "#23334B"
        accent_color = "#35D6E8"
        secondary_color = "#9875F5"
        input_bg = "#111D30"
    else:
        text_color = "#17253B"
        muted_color = "#687A91"
        card_bg = "#FFFFFF"
        border_color = "#DCE6F0"
        accent_color = "#089FB7"
        secondary_color = "#7957D5"
        input_bg = "#FFFFFF"

    # =========================================
    # PAGE HEADER
    # =========================================

    st.html(
        f"""
        <div style="
            margin-bottom:25px;
        ">
            <div style="
                color:{accent_color};
                font-family:'DM Mono',monospace;
                font-size:10px;
                letter-spacing:2px;
                margin-bottom:10px;
            ">
                AURELIA / INTELLIGENCE WORKSPACE
            </div>

            <div style="
                font-family:'Space Grotesk',sans-serif;
                font-size:32px;
                font-weight:700;
                color:{text_color};
                line-height:1.2;
            ">
                Email Analysis Lab
            </div>

            <div style="
                color:{muted_color};
                font-size:13px;
                margin-top:9px;
                line-height:1.6;
            ">
                Inspect, analyse and investigate potentially
                suspicious email communications.
            </div>
        </div>
        """
    )

    # =========================================
    # SPLIT SCREEN LAYOUT
    # =========================================

    input_col, result_col = st.columns(
        [1.05, 0.95],
        gap="large"
    )

    # =========================================
    # INPUT TERMINAL
    # =========================================

    with input_col:

        with st.container(border=True):

            st.html(
                f"""
                <div style="
                    color:{accent_color};
                    font-family:'DM Mono',monospace;
                    font-size:10px;
                    letter-spacing:1.5px;
                    margin-bottom:13px;
                ">
                    01 / INPUT TERMINAL
                </div>

                <div style="
                    font-family:'Space Grotesk',sans-serif;
                    font-size:19px;
                    font-weight:650;
                    color:{text_color};
                    margin-bottom:8px;
                ">
                    Email Inspection
                </div>

                <div style="
                    color:{muted_color};
                    font-size:12px;
                    line-height:1.6;
                    margin-bottom:18px;
                ">
                    Paste the email communication below
                    to initiate a threat intelligence scan.
                </div>
                """
            )

            email_text = st.text_area(
                "Email Content",
                height=340,
                placeholder=(
                    "Paste a sample email here for analysis...\n\n"
                    "Example:\n"
                    "Dear Customer,\n\n"
                    "Your account has been suspended. "
                    "Verify your password immediately "
                    "using the link below..."
                ),
                label_visibility="collapsed",
                key="email_analysis_input"
            )

            character_count = len(email_text)

            st.html(
                f"""
                <div style="
                    display:flex;
                    justify-content:space-between;
                    align-items:center;
                    margin-top:5px;
                    margin-bottom:17px;
                ">
                    <span style="
                        color:{muted_color};
                        font-family:'DM Mono',monospace;
                        font-size:9px;
                        letter-spacing:1px;
                    ">
                        INPUT CHARACTER COUNT
                    </span>

                    <span style="
                        color:{accent_color};
                        font-family:'DM Mono',monospace;
                        font-size:11px;
                    ">
                        {character_count:,}
                    </span>
                </div>
                """
            )

            analyze_clicked = st.button(
                "⌕  INITIATE EMAIL ANALYSIS",
                use_container_width=True,
                type="primary",
                key="initiate_email_analysis"
            )

            st.html(
                f"""
                <div style="
                    border-top:1px solid {border_color};
                    margin-top:18px;
                    padding-top:13px;
                    color:{muted_color};
                    font-family:'DM Mono',monospace;
                    font-size:9px;
                    letter-spacing:1px;
                    line-height:1.8;
                ">
                    ANALYSIS PROTOCOL / ACTIVE
                    <br>
                    RULE-BASED INDICATOR INSPECTION
                </div>
                """
            )

    # =========================================
    # PROCESS EMAIL ANALYSIS
    # =========================================

    if analyze_clicked:

        if email_text.strip():

            result = analyze_email(email_text)

            analysis_timestamp = datetime.now()

            report_id = generate_report_id()

            new_investigation = {
                "report_id": report_id,
                "risk": result["risk"],
                "total_indicators": result["total_indicators"],
                "timestamp": analysis_timestamp,
                "indicators": result["indicators"].copy()
            }

            st.session_state.analysis_history.append(
                new_investigation
            )

            save_investigation(new_investigation)

            st.session_state.latest_analysis = {
                "result": result,
                "report_id": report_id,
                "timestamp": analysis_timestamp
            }

        else:

            st.warning(
                "Please enter email content before analysis."
            )

    # =========================================
    # INTELLIGENCE OUTPUT
    # =========================================

    with result_col:

        with st.container(border=True):

            st.html(
                f"""
                <div style="
                    color:{accent_color};
                    font-family:'DM Mono',monospace;
                    font-size:10px;
                    letter-spacing:1.5px;
                    margin-bottom:13px;
                ">
                    02 / INTELLIGENCE OUTPUT
                </div>

                <div style="
                    font-family:'Space Grotesk',sans-serif;
                    font-size:19px;
                    font-weight:650;
                    color:{text_color};
                    margin-bottom:18px;
                ">
                    Analysis Results
                </div>
                """
            )

            # =====================================
            # CHECK WHETHER ANALYSIS EXISTS
            # =====================================

            if "latest_analysis" in st.session_state:

                latest = st.session_state.latest_analysis

                result = latest["result"]
                report_id = latest["report_id"]
                analysis_timestamp = latest["timestamp"]

                # =================================
                # RISK COLOR
                # =================================

                risk_color = (
                    "#FF6B83" if result["risk"] == "High"
                    else "#F5BC62" if result["risk"] == "Medium"
                    else "#43D9A3"
                )

                # =================================
                # RISK CLASSIFICATION
                # =================================

                st.html(
                    f"""
                    <div style="
                        background:{card_bg};
                        border:1px solid {risk_color};
                        border-radius:13px;
                        padding:19px;
                        box-shadow:0 0 17px {risk_color}22;
                    ">

                        <div style="
                            color:{muted_color};
                            font-family:'DM Mono',monospace;
                            font-size:10px;
                            letter-spacing:1.5px;
                        ">
                            RISK CLASSIFICATION
                        </div>

                        <div style="
                            font-family:'Space Grotesk',sans-serif;
                            font-size:30px;
                            font-weight:700;
                            color:{risk_color};
                            margin-top:8px;
                            text-shadow:0 0 13px {risk_color}55;
                        ">
                            {html.escape(result["risk"].upper())}
                        </div>

                        <div style="
                            color:{muted_color};
                            font-size:13px;
                            margin-top:7px;
                        ">
                            {result["total_indicators"]}
                            indicator(s) detected
                        </div>

                    </div>
                    """
                )

                # =================================
                # REPORT METADATA
                # =================================

                st.html(
                    f"""
                    <div style="
                        display:grid;
                        grid-template-columns:1fr 1fr;
                        gap:10px;
                        margin-top:12px;
                    ">

                        <div style="
                            background:{card_bg};
                            border:1px solid {border_color};
                            border-radius:10px;
                            padding:12px;
                        ">
                            <div style="
                                color:{muted_color};
                                font-size:10px;
                            ">
                                REPORT IDENTIFIER
                            </div>

                            <div style="
                                color:{text_color};
                                font-family:'DM Mono',monospace;
                                font-size:11px;
                                margin-top:7px;
                                overflow-wrap:anywhere;
                            ">
                                {html.escape(report_id)}
                            </div>
                        </div>

                        <div style="
                            background:{card_bg};
                            border:1px solid {border_color};
                            border-radius:10px;
                            padding:12px;
                        ">
                            <div style="
                                color:{muted_color};
                                font-size:10px;
                            ">
                                ANALYSIS TIMESTAMP
                            </div>

                            <div style="
                                color:{text_color};
                                font-family:'DM Mono',monospace;
                                font-size:11px;
                                margin-top:7px;
                            ">
                                {analysis_timestamp.strftime("%d %b %Y")}
                                <br>
                                {analysis_timestamp.strftime("%I:%M:%S %p")}
                            </div>
                        </div>

                    </div>
                    """
                )

                # =================================
                # RISK INTERPRETATION
                # =================================

                risk_explanations = {
                    "High": (
                        "At least one high-severity indicator was "
                        "detected. Treat this message with caution."
                    ),

                    "Medium": (
                        "Potentially suspicious patterns were "
                        "detected. Review the message carefully."
                    ),

                    "Low": (
                        "No indicators from the current detection "
                        "rules were found. This does not guarantee "
                        "that the email is safe."
                    )
                }

                st.html(
                    f"""
                    <div style="
                        background:{card_bg};
                        border:1px solid {border_color};
                        border-left:3px solid {risk_color};
                        border-radius:9px;
                        padding:14px;
                        margin-top:13px;
                    ">

                        <div style="
                            color:{text_color};
                            font-family:'DM Mono',monospace;
                            font-size:10px;
                            letter-spacing:1px;
                        ">
                            RISK INTERPRETATION
                        </div>

                        <div style="
                            color:{muted_color};
                            font-size:12px;
                            line-height:1.7;
                            margin-top:8px;
                        ">
                            {html.escape(risk_explanations[result["risk"]])}
                        </div>

                    </div>
                    """
                )

                # =================================
                # DETECTED INDICATORS HEADING
                # =================================

                st.html(
                    f"""
                    <div style="
                        font-family:'Space Grotesk',sans-serif;
                        font-size:17px;
                        font-weight:650;
                        color:{text_color};
                        margin-top:23px;
                        margin-bottom:12px;
                    ">
                        Detected Indicators
                    </div>
                    """
                )

                # =================================
                # INDIVIDUAL INDICATOR CARDS
                # =================================

                if result["indicators"]:

                    for item in result["indicators"]:

                        severity = item["severity"]

                        severity_color = (
                            "#FF6B83" if severity == "High"
                            else "#F5BC62" if severity == "Medium"
                            else "#43D9A3"
                        )

                        category = html.escape(item["category"])

                        description = html.escape(
                            item["indicator"]
                        )

                        st.html(
                            f"""
                            <div style="
                                background:{card_bg};
                                border:1px solid {border_color};
                                border-radius:10px;
                                padding:14px;
                                margin-bottom:10px;
                                border-left:3px solid {severity_color};
                            ">

                                <div style="
                                    display:flex;
                                    justify-content:space-between;
                                    align-items:center;
                                    gap:8px;
                                    flex-wrap:wrap;
                                ">

                                    <strong style="
                                        color:{text_color};
                                        font-size:13px;
                                    ">
                                        {category}
                                    </strong>

                                    <span style="
                                        color:{severity_color};
                                        border:1px solid {severity_color};
                                        border-radius:20px;
                                        padding:3px 9px;
                                        font-family:'DM Mono',monospace;
                                        font-size:9px;
                                    ">
                                        {html.escape(severity.upper())}
                                    </span>

                                </div>

                                <div style="
                                    color:{muted_color};
                                    font-size:12px;
                                    line-height:1.6;
                                    margin-top:9px;
                                ">
                                    {description}
                                </div>

                            </div>
                            """
                        )

                else:

                    st.info(
                        "No indicators were detected by the current rules."
                    )

                # =================================
                # ANALYSIS DISCLAIMER
                # =================================

                st.caption(
                    "AURELIA uses preliminary rule-based detection. "
                    "Risk classifications are indicators for review, "
                    "not definitive proof of malicious activity."
                )

            # =====================================
            # EMPTY RESULTS STATE
            # =====================================

            else:

                st.html(
                    f"""
                    <div style="
                        min-height:360px;
                        display:flex;
                        flex-direction:column;
                        align-items:center;
                        justify-content:center;
                        text-align:center;
                        background:{card_bg};
                        border:1px dashed {border_color};
                        border-radius:12px;
                        padding:25px;
                    ">

                        <div style="
                            font-size:38px;
                            color:{accent_color};
                            margin-bottom:15px;
                        ">
                            ◈
                        </div>

                        <div style="
                            font-family:'Space Grotesk',sans-serif;
                            font-size:17px;
                            font-weight:650;
                            color:{text_color};
                        ">
                            Awaiting Analysis
                        </div>

                        <div style="
                            color:{muted_color};
                            font-size:12px;
                            line-height:1.7;
                            margin-top:9px;
                            max-width:250px;
                        ">
                            Submit email content through the
                            input terminal to generate your
                            threat intelligence report.
                        </div>

                        <div style="
                            color:{accent_color};
                            font-family:'DM Mono',monospace;
                            font-size:9px;
                            letter-spacing:1.5px;
                            margin-top:22px;
                        ">
                            SYSTEM READY / STANDING BY
                        </div>

                    </div>
                    """
                )



# =========================================================
# PAGE 3 — THREAT ANALYTICS
# =========================================================

elif page == "Threat Analytics":

    # -----------------------------------------
    # THEME CONFIGURATION
    # -----------------------------------------

    if st.session_state.theme == "dark":
        text_color = "#EAF2FF"
        muted_color = "#91A1B8"
        card_bg = "rgba(18, 30, 48, 0.88)"
        border_color = "rgba(75, 105, 145, 0.35)"
        accent_color = "#35D6E8"
        secondary_color = "#9875F5"
        high_color = "#FF6B83"
        medium_color = "#F5BC62"
        low_color = "#43D9A3"
        grid_color = "rgba(145, 161, 184, 0.12)"
    else:
        text_color = "#17253B"
        muted_color = "#687A91"
        card_bg = "rgba(255, 255, 255, 0.92)"
        border_color = "rgba(90, 120, 155, 0.22)"
        accent_color = "#089FB7"
        secondary_color = "#7957D5"
        high_color = "#E45C78"
        medium_color = "#D69A36"
        low_color = "#239B75"
        grid_color = "rgba(80, 100, 125, 0.12)"

    # -----------------------------------------
    # PAGE HEADER
    # -----------------------------------------

    st.html("""
        <div style="
            font-family:'DM Mono',monospace;
            font-size:10px;
            letter-spacing:2.5px;
            color:#35D6E8;
            margin-bottom:9px;
        ">
            AURELIA / INTELLIGENCE DIVISION
        </div>
    """)

    st.html(f"""
        <div style="
            font-family:'Space Grotesk',sans-serif;
            font-size:36px;
            font-weight:750;
            line-height:1.15;
            color:{text_color};
            letter-spacing:-1px;
        ">
            Threat Analytics
        </div>

        <div style="
            font-family:'DM Sans',sans-serif;
            font-size:14px;
            color:{muted_color};
            margin-top:9px;
            margin-bottom:20px;
        ">
            Monitor investigation activity, identify risk patterns
            and examine detected threat indicators.
        </div>

        <div style="
            height:1px;
            background:linear-gradient(
                90deg,
                {accent_color},
                {secondary_color},
                transparent
            );
            margin-bottom:22px;
        "></div>
    """)

    history = st.session_state.analysis_history

    # -----------------------------------------
    # CALCULATE RISK COUNTS
    # -----------------------------------------

    total_emails = len(history)

    high_risk = sum(
        1 for item in history
        if item.get("risk") == "High"
    )

    medium_risk = sum(
        1 for item in history
        if item.get("risk") == "Medium"
    )

    low_risk = sum(
        1 for item in history
        if item.get("risk") == "Low"
    )


    # -----------------------------------------
    # KPI CARDS — HOLOGRAPHIC INTERFACE
    # -----------------------------------------

    st.html(f"""
        <div style="
            font-family:'DM Mono',monospace;
            font-size:10px;
            letter-spacing:2.5px;
            color:{muted_color};
            margin-bottom:15px;
            padding-left:2px;
            text-shadow:0 0 10px {accent_color}55;
        ">
            ◈ SYSTEM PERFORMANCE / OVERVIEW
        </div>
    """)

    kpi_data = [
        ("TOTAL INVESTIGATIONS", total_emails, "#35D6E8", "◈"),
        ("HIGH RISK", high_risk, "#FF557D", "▲"),
        ("MEDIUM RISK", medium_risk, "#B18CFF", "◆"),
        ("LOW RISK", low_risk, "#43E6B0", "●")
    ]

    kpi_html = """
    <div style="
        display:grid;
        grid-template-columns:repeat(4,minmax(0,1fr));
        gap:14px;
        width:100%;
        margin-bottom:23px;
    ">
    """

    for label, value, color, symbol in kpi_data:

        percentage = min(
            100,
            value / max(total_emails, 1) * 100
        )

        kpi_html += f"""
        <div style="
            position:relative;
            min-width:0;
            padding:19px 16px 17px;
            border-radius:15px;
            overflow:hidden;
            background:
                linear-gradient(
                    145deg,
                    {color}12 0%,
                    rgba(10,18,35,0.72) 48%,
                    {color}08 100%
                );
            border:1px solid {color}55;
            border-top:2px solid {color};
            box-shadow:
                0 0 10px {color}18,
                0 0 25px {color}12,
                inset 0 0 22px {color}09;
            backdrop-filter:blur(14px);
            -webkit-backdrop-filter:blur(14px);
        ">

            <div style="
                position:absolute;
                top:0;
                right:0;
                width:75px;
                height:75px;
                background:radial-gradient(
                    circle,
                    {color}22 0%,
                    transparent 72%
                );
                pointer-events:none;
            "></div>

            <div style="
                display:flex;
                justify-content:space-between;
                align-items:center;
                gap:5px;
                position:relative;
                z-index:1;
            ">
                <div style="
                    font-family:'DM Mono',monospace;
                    font-size:9px;
                    letter-spacing:1.1px;
                    color:{muted_color};
                    line-height:1.5;
                ">
                    {label}
                </div>

                <div style="
                    color:{color};
                    font-size:18px;
                    text-shadow:
                        0 0 7px {color},
                        0 0 16px {color};
                ">
                    {symbol}
                </div>
            </div>

            <div style="
                font-family:'Space Grotesk',sans-serif;
                font-size:35px;
                font-weight:700;
                color:{text_color};
                margin-top:13px;
                line-height:1.1;
                text-shadow:
                    0 0 12px {color}55,
                    0 0 25px {color}25;
                position:relative;
                z-index:1;
            ">
                {value}
            </div>

            <div style="
                font-family:'DM Mono',monospace;
                font-size:8px;
                letter-spacing:1.5px;
                color:{color};
                margin-top:9px;
                opacity:0.85;
            ">
                LIVE METRIC
            </div>

            <div style="
                height:4px;
                background:{color}20;
                border-radius:10px;
                margin-top:13px;
                overflow:hidden;
                box-shadow:inset 0 0 5px rgba(0,0,0,0.3);
            ">
                <div style="
                    height:100%;
                    width:{percentage}%;
                    background:linear-gradient(
                        90deg,
                        {color}88,
                        {color},
                        #FFFFFF
                    );
                    box-shadow:
                        0 0 8px {color},
                        0 0 16px {color};
                    border-radius:10px;
                "></div>
            </div>

            <div style="
                position:absolute;
                bottom:0;
                left:15%;
                width:70%;
                height:1px;
                background:linear-gradient(
                    90deg,
                    transparent,
                    {color}99,
                    transparent
                );
                box-shadow:0 0 8px {color};
            "></div>

        </div>
        """

    kpi_html += "</div>"

    st.html(kpi_html)

    # -----------------------------------------
    # PREPARE CHART THEME
    # -----------------------------------------

    chart_font = dict(
        family="DM Sans, Arial, sans-serif",
        size=12,
        color=text_color
    )

    chart_layout = dict(
    paper_bgcolor="rgba(0,0,0,0)",
    plot_bgcolor="rgba(0,0,0,0)",
    font=chart_font,
    autosize=True
)

    # -----------------------------------------
    # ANALYTICS SECTION LABEL
    # -----------------------------------------

    st.html(f"""
        <div style="
            font-family:'DM Mono',monospace;
            font-size:10px;
            letter-spacing:2px;
            color:{muted_color};
            margin-top:12px;
            margin-bottom:12px;
        ">
            THREAT INTELLIGENCE / DATA VISUALIZATION
        </div>
    """)

    # -----------------------------------------
    # TOP ANALYTICS ROW
    # -----------------------------------------

    chart_col1, chart_col2 = st.columns(
        [1, 1],
        gap="large"
    )




    # =========================================
    # RISK DISTRIBUTION — CYBERPUNK HOLOGRAM
    # =========================================

    with chart_col1:

        # -------------------------------------
        # CHART HEADER
        # -------------------------------------

        st.html(f"""
            <div style="
                padding:13px 15px;
                border:1px solid {border_color};
                border-radius:11px 11px 0 0;
                background:{card_bg};
                border-bottom:2px solid #35D6E8;
                box-shadow:
                    0 0 12px rgba(53,214,232,0.12),
                    inset 0 0 15px rgba(53,214,232,0.035);
            ">
                <div style="
                    font-family:'Space Grotesk',sans-serif;
                    font-size:17px;
                    font-weight:650;
                    color:{text_color};
                ">
                    Risk Distribution
                </div>

                <div style="
                    font-family:'DM Mono',monospace;
                    font-size:9px;
                    letter-spacing:1.5px;
                    color:{muted_color};
                    margin-top:5px;
                ">
                    CYBERNETIC THREAT CLASSIFICATION
                </div>
            </div>
        """)

        # -------------------------------------
        # RISK DATA
        # -------------------------------------

        risk_labels = [
            "HIGH",
            "MEDIUM",
            "LOW"
        ]

        risk_values = [
            high_risk,
            medium_risk,
            low_risk
        ]

        risk_colors = [
            "#FF4F91",
            "#B66BFF",
            "#31E8FF"
        ]

        if total_emails > 0:

            # ---------------------------------
            # SVG GEOMETRY
            # ---------------------------------

            cx = 200
            cy = 185

            radius = 108
            circumference = 2 * math.pi * radius

            gap = 5
            offset = 0

            svg_segments = ""

            # ---------------------------------
            # GENERATE RISK SEGMENTS
            # ---------------------------------

            for value, color in zip(
                risk_values,
                risk_colors
            ):

                if value <= 0:
                    continue

                segment_length = (
                    circumference * value / total_emails
                )

                visible_length = max(
                    0,
                    segment_length - gap
                )

                if visible_length <= 0:
                    offset += segment_length
                    continue

                dash_array = (
                    f"{visible_length} "
                    f"{circumference - visible_length}"
                )

                svg_segments += f"""

                    <!-- SOFT NEON GLOW -->

                    <circle
                        cx="{cx}"
                        cy="{cy}"
                        r="{radius}"
                        fill="none"
                        stroke="{color}"
                        stroke-width="34"
                        stroke-dasharray="{dash_array}"
                        stroke-dashoffset="{-offset}"
                        transform="rotate(-90 {cx} {cy})"
                        opacity="0.22"
                        filter="url(#glow)"
                    />

                    <!-- TRANSLUCENT GLASS LAYER -->

                    <circle
                        cx="{cx}"
                        cy="{cy}"
                        r="{radius}"
                        fill="none"
                        stroke="{color}"
                        stroke-width="24"
                        stroke-dasharray="{dash_array}"
                        stroke-dashoffset="{-offset}"
                        transform="rotate(-90 {cx} {cy})"
                        opacity="0.65"
                    />

                    <!-- BRIGHT NEON EDGE -->

                    <circle
                        cx="{cx}"
                        cy="{cy}"
                        r="{radius}"
                        fill="none"
                        stroke="{color}"
                        stroke-width="2"
                        stroke-dasharray="{dash_array}"
                        stroke-dashoffset="{-offset}"
                        transform="rotate(-90 {cx} {cy})"
                        opacity="0.95"
                        filter="url(#glow)"
                    />

                """

                offset += segment_length

            # ---------------------------------
            # COMPLETE SVG
            # ---------------------------------

            donut_svg = f"""
            <div style="
                width:100%;
                display:flex;
                flex-direction:column;
                align-items:center;
                justify-content:center;
                background:
                    radial-gradient(
                        ellipse at center,
                        rgba(53,214,232,0.08),
                        transparent 65%
                    ),
                    {card_bg};
                padding:12px 8px 15px;
                box-sizing:border-box;
            ">

                <svg
                    viewBox="0 0 400 370"
                    width="100%"
                    style="
                        max-width:370px;
                        height:auto;
                        overflow:visible;
                    "
                    xmlns="http://www.w3.org/2000/svg"
                >

                    <defs>

                        <radialGradient id="coreGradient">
                            <stop offset="0%"
                                stop-color="#263B63"/>
                            <stop offset="100%"
                                stop-color="#0A1428"/>
                        </radialGradient>

                        <filter id="glow"
                            x="-100%"
                            y="-100%"
                            width="300%"
                            height="300%">

                            <feGaussianBlur
                                stdDeviation="6"
                                result="blurred"/>

                            <feMerge>
                                <feMergeNode in="blurred"/>
                                <feMergeNode in="SourceGraphic"/>
                            </feMerge>

                        </filter>

                    </defs>

                    <!-- OUTER HUD RINGS -->

                    <circle
                        cx="{cx}" cy="{cy}" r="164"
                        fill="none"
                        stroke="#35D6E8"
                        stroke-width="1"
                        stroke-opacity="0.20"
                    />

                    <circle
                        cx="{cx}" cy="{cy}" r="153"
                        fill="none"
                        stroke="#9875F5"
                        stroke-width="1"
                        stroke-dasharray="3 8"
                        stroke-opacity="0.35"
                    />

                    <circle
                        cx="{cx}" cy="{cy}" r="176"
                        fill="none"
                        stroke="#35D6E8"
                        stroke-width="2"
                        stroke-dasharray="2 13"
                        stroke-opacity="0.40"
                    />

                    <!-- DONUT BACKGROUND -->

                    <circle
                        cx="{cx}" cy="{cy}"
                        r="{radius}"
                        fill="none"
                        stroke="#263953"
                        stroke-width="25"
                        opacity="0.85"
                    />

                    <!-- GENERATED RISK SEGMENTS -->

                    {svg_segments}

                    <!-- CENTRAL GLASS CORE -->

                    <circle
                        cx="{cx}" cy="{cy}"
                        r="76"
                        fill="url(#coreGradient)"
                        stroke="#35D6E8"
                        stroke-width="1.5"
                        stroke-opacity="0.65"
                    />

                    <circle
                        cx="{cx}" cy="{cy}"
                        r="67"
                        fill="none"
                        stroke="#9875F5"
                        stroke-width="1"
                        stroke-dasharray="2 6"
                        opacity="0.75"
                    />

                    <circle
                        cx="{cx}" cy="{cy}"
                        r="58"
                        fill="none"
                        stroke="#35D6E8"
                        stroke-width="1"
                        opacity="0.25"
                    />

                    <!-- CENTER TEXT -->

                    <text
                        x="{cx}"
                        y="176"
                        text-anchor="middle"
                        fill="#35D6E8"
                        font-family="monospace"
                        font-size="10"
                        letter-spacing="3"
                    >
                        TOTAL REPORTS
                    </text>

                    <text
                        x="{cx}"
                        y="220"
                        text-anchor="middle"
                        fill="{text_color}"
                        font-family="Arial, sans-serif"
                        font-size="39"
                        font-weight="700"
                    >
                        {total_emails}
                    </text>

                    <text
                        x="{cx}"
                        y="244"
                        text-anchor="middle"
                        fill="#9875F5"
                        font-family="monospace"
                        font-size="9"
                        letter-spacing="2"
                    >
                        AURELIA CORE
                    </text>

                    <!-- HUD MARKERS -->

                    <path
                        d="
                            M 200 8 L 200 22
                            M 200 348 L 200 362
                            M 20 185 L 34 185
                            M 366 185 L 380 185
                        "
                        stroke="#35D6E8"
                        stroke-width="2"
                        stroke-linecap="round"
                        opacity="0.75"
                    />

                </svg>

                <!-- NEON LEGEND -->

                <div style="
                    display:flex;
                    justify-content:center;
                    align-items:center;
                    flex-wrap:wrap;
                    gap:18px;
                    padding:4px 0 12px;
                    font-family:monospace;
                    font-size:10px;
                ">

                    <span style="color:#FF4F91;">
                        ● HIGH &nbsp; {high_risk}
                    </span>

                    <span style="color:#B66BFF;">
                        ● MEDIUM &nbsp; {medium_risk}
                    </span>

                    <span style="color:#31E8FF;">
                        ● LOW &nbsp; {low_risk}
                    </span>

                </div>

                <div style="
                    font-family:monospace;
                    font-size:8px;
                    letter-spacing:2px;
                    color:{muted_color};
                    text-align:center;
                ">
                    HOLOGRAPHIC THREAT MONITOR
                </div>

            </div>
            """

            # ---------------------------------
            # RENDER USING COMPONENTS.HTML
            # ---------------------------------

            components.html(
                donut_svg,
                height=430,
                scrolling=False
            )

        else:

            st.html(f"""
                <div style="
                    height:350px;
                    display:flex;
                    flex-direction:column;
                    justify-content:center;
                    align-items:center;
                    background:{card_bg};
                    border:1px solid {border_color};
                    border-top:0;
                    border-radius:0 0 11px 11px;
                    color:{muted_color};
                    text-align:center;
                ">
                    <div style="
                        font-size:34px;
                        color:#35D6E8;
                        text-shadow:0 0 18px #35D6E8;
                    ">◈</div>

                    <div style="
                        font-size:14px;
                        margin-top:10px;
                    ">
                        Awaiting investigation data
                    </div>

                    <div style="
                        font-size:11px;
                        margin-top:5px;
                    ">
                        Run an email analysis to activate the monitor.
                    </div>
                </div>
            """)








    # =========================================
    # INDICATOR FREQUENCY — HOLOGRAPHIC BARS
    # =========================================

    with chart_col2:

        st.html(f"""
            <div style="
                padding:16px 17px;
                border:1px solid {border_color};
                border-radius:12px 12px 0 0;
                background:linear-gradient(135deg, {card_bg}, rgba(53,214,232,0.07));
                border-bottom:2px solid {secondary_color};
                box-shadow:0 0 15px rgba(155,107,255,0.12);
            ">
                <div style="
                    font-family:'Space Grotesk',sans-serif;
                    font-size:18px;
                    font-weight:700;
                    color:{text_color};
                    letter-spacing:0.3px;
                ">
                    Indicator Frequency
                </div>
                <div style="
                    font-family:'DM Mono',monospace;
                    font-size:9px;
                    letter-spacing:1.5px;
                    color:{secondary_color};
                    margin-top:6px;
                    text-shadow:0 0 9px {secondary_color};
                ">
                    ◈ DETECTION CATEGORY BREAKDOWN
                </div>
            </div>
        """)

        category_counts = {}

        for email_item in history:

            for indicator in email_item.get("indicators", []):

                category = indicator.get(
                    "category",
                    "Uncategorized"
                )

                category_counts[category] = (
                    category_counts.get(category, 0) + 1
                )

        if category_counts:

            categories = list(category_counts.keys())
            counts = list(category_counts.values())

            neon_palette = [
                "#35D6E8",
                "#A78BFA",
                "#FF6BCA",
                "#43D9A3",
                "#F5BC62"
            ]

            bar_colors = [
                neon_palette[i % len(neon_palette)]
                for i in range(len(categories))
            ]

            indicator_fig = px.bar(
                x=counts,
                y=categories,
                orientation="h",
                color=categories,
                color_discrete_sequence=bar_colors
            )

            indicator_fig.update_traces(
                texttemplate="<b>%{x}</b>",
                textposition="outside",
                textfont=dict(
                    family="DM Mono",
                    size=12,
                    color=text_color
                ),
                marker=dict(
                    line=dict(
                        color="rgba(255,255,255,0.35)",
                        width=0.8
                    ),
                    opacity=0.92
                ),
                hovertemplate=(
                    "<b>%{y}</b><br>"
                    "DETECTIONS: %{x}"
                    "<extra></extra>"
                )
            )

            indicator_fig.update_layout(
                **chart_layout,
                height=350,
                showlegend=False,
                bargap=0.48,
                xaxis=dict(
                    title="DETECTION COUNT",
                    title_font=dict(
                        family="DM Mono",
                        size=9,
                        color=secondary_color
                    ),
                    tickfont=dict(
                        family="DM Mono",
                        size=9,
                        color=muted_color
                    ),
                    gridcolor="rgba(53,214,232,0.12)",
                    zeroline=False,
                    rangemode="tozero"
                ),
                yaxis=dict(
                    title="",
                    tickfont=dict(
                        family="DM Sans",
                        color=text_color,
                        size=11
                    ),
                    showgrid=False,
                    autorange="reversed"
                ),
                margin=dict(
                    t=30,
                    b=55,
                    l=20,
                    r=35
                ),
                hoverlabel=dict(
                    bgcolor="#172437",
                    bordercolor=secondary_color,
                    font=dict(
                        family="DM Mono",
                        color="#F3F0E8",
                        size=11
                    )
                )
            )

            st.plotly_chart(
                indicator_fig,
                use_container_width=True,
                config={"displayModeBar": False}
            )

            st.html(f"""
                <div style="
                    padding:11px 15px;
                    background:linear-gradient(90deg, rgba(155,107,255,0.09), rgba(53,214,232,0.04));
                    border:1px solid rgba(155,107,255,0.25);
                    border-top:0;
                    border-radius:0 0 12px 12px;
                    display:flex;
                    justify-content:space-between;
                    align-items:center;
                ">
                    <span style="
                        font-family:'DM Mono',monospace;
                        font-size:9px;
                        letter-spacing:1px;
                        color:{muted_color};
                    ">TOTAL DETECTIONS</span>
                    <span style="
                        font-family:'Space Grotesk',sans-serif;
                        font-size:17px;
                        font-weight:700;
                        color:{secondary_color};
                        text-shadow:0 0 10px {secondary_color};
                    ">{sum(counts)}</span>
                </div>
            """)

        else:

            st.html(f"""
                <div style="
                    height:350px;
                    display:flex;
                    flex-direction:column;
                    justify-content:center;
                    align-items:center;
                    background:linear-gradient(145deg, {card_bg}, rgba(155,107,255,0.06));
                    border:1px solid {border_color};
                    border-top:0;
                    border-radius:0 0 12px 12px;
                    color:{muted_color};
                    text-align:center;
                    box-shadow:inset 0 0 35px rgba(155,107,255,0.04);
                ">
                    <div style="
                        font-size:38px;
                        color:{secondary_color};
                        text-shadow:0 0 18px {secondary_color};
                    ">⌁</div>
                    <div style="
                        font-family:'Space Grotesk',sans-serif;
                        font-size:15px;
                        color:{text_color};
                        margin-top:12px;
                    ">No indicators detected</div>
                    <div style="
                        font-family:'DM Mono',monospace;
                        font-size:9px;
                        letter-spacing:1px;
                        margin-top:7px;
                    ">AWAITING DETECTION DATA</div>
                </div>
            """)

    # -----------------------------------------
    # SECOND ANALYTICS ROW
    # -----------------------------------------

    st.html("""
        <div style="height:24px;"></div>
    """)

    chart_col3, chart_col4 = st.columns(
        [1, 1],
        gap="large"
    )

    # =========================================
    # SEVERITY DISTRIBUTION — NEON INTELLIGENCE
    # =========================================

    with chart_col3:

        st.html(f"""
            <div style="
                padding:16px 17px;
                border:1px solid {border_color};
                border-radius:12px 12px 0 0;
                background:linear-gradient(135deg, {card_bg}, rgba(255,107,131,0.07));
                border-bottom:2px solid {high_color};
                box-shadow:0 0 15px rgba(255,107,131,0.10);
            ">
                <div style="
                    font-family:'Space Grotesk',sans-serif;
                    font-size:18px;
                    font-weight:700;
                    color:{text_color};
                ">
                    Severity Analysis
                </div>
                <div style="
                    font-family:'DM Mono',monospace;
                    font-size:9px;
                    letter-spacing:1.5px;
                    color:{high_color};
                    margin-top:6px;
                    text-shadow:0 0 9px {high_color};
                ">
                    ◈ INDICATOR SEVERITY BREAKDOWN
                </div>
            </div>
        """)

        severity_counts = {
            "High": 0,
            "Medium": 0,
            "Low": 0
        }

        for email_item in history:

            for indicator in email_item.get("indicators", []):

                severity = indicator.get(
                    "severity",
                    ""
                ).capitalize()

                if severity in severity_counts:
                    severity_counts[severity] += 1

        severity_data = pd.DataFrame({
            "Severity": list(severity_counts.keys()),
            "Count": list(severity_counts.values())
        })

        if severity_data["Count"].sum() > 0:

            severity_fig = px.bar(
                severity_data,
                x="Severity",
                y="Count",
                color="Severity",
                text="Count",
                color_discrete_map={
                    "High": high_color,
                    "Medium": medium_color,
                    "Low": low_color
                }
            )

            severity_fig.update_traces(
                textposition="outside",
                texttemplate="<b>%{y}</b>",
                textfont=dict(
                    family="DM Mono",
                    size=13,
                    color=text_color
                ),
                marker=dict(
                    line=dict(
                        color="rgba(255,255,255,0.38)",
                        width=0.8
                    ),
                    opacity=0.93
                ),
                hovertemplate=(
                    "<b>%{x} SEVERITY</b><br>"
                    "INDICATORS: %{y}"
                    "<extra></extra>"
                )
            )

            severity_fig.update_layout(
                **chart_layout,
                height=350,
                showlegend=False,
                bargap=0.58,
                xaxis=dict(
                    title="SEVERITY LEVEL",
                    tickfont=dict(
                        family="DM Mono",
                        size=10,
                        color=text_color
                    ),
                    title_font=dict(
                        family="DM Mono",
                        size=9,
                        color=high_color
                    ),
                    showgrid=False,
                    zeroline=False
                ),
                yaxis=dict(
                    title="INDICATOR COUNT",
                    tickfont=dict(
                        family="DM Mono",
                        size=9,
                        color=muted_color
                    ),
                    title_font=dict(
                        family="DM Mono",
                        size=9,
                        color=high_color
                    ),
                    gridcolor="rgba(255,107,131,0.13)",
                    rangemode="tozero",
                    dtick=1
                ),
                margin=dict(
                    t=30,
                    b=55,
                    l=45,
                    r=25
                ),
                hoverlabel=dict(
                    bgcolor="#172437",
                    bordercolor=high_color,
                    font=dict(
                        family="DM Mono",
                        color="#F3F0E8",
                        size=11
                    )
                )
            )

            st.plotly_chart(
                severity_fig,
                use_container_width=True,
                config={"displayModeBar": False}
            )

            severity_total = int(
                severity_data["Count"].sum()
            )

            st.html(f"""
                <div style="
                    padding:12px 14px;
                    background:linear-gradient(90deg, rgba(255,107,131,0.08), rgba(245,188,98,0.04), rgba(67,217,163,0.06));
                    border:1px solid rgba(255,107,131,0.24);
                    border-top:0;
                    border-radius:0 0 12px 12px;
                ">
                    <div style="
                        display:flex;
                        justify-content:space-between;
                        align-items:center;
                    ">
                        <span style="
                            font-family:'DM Mono',monospace;
                            font-size:9px;
                            letter-spacing:1px;
                            color:{muted_color};
                        ">CLASSIFIED INDICATORS</span>
                        <span style="
                            font-family:'Space Grotesk',sans-serif;
                            font-size:18px;
                            font-weight:700;
                            color:{high_color};
                            text-shadow:0 0 10px {high_color};
                        ">{severity_total}</span>
                    </div>
                    <div style="
                        display:flex;
                        gap:15px;
                        flex-wrap:wrap;
                        margin-top:10px;
                        font-family:'DM Mono',monospace;
                        font-size:9px;
                    ">
                        <span style="color:{high_color};">● HIGH: {severity_counts["High"]}</span>
                        <span style="color:{medium_color};">● MEDIUM: {severity_counts["Medium"]}</span>
                        <span style="color:{low_color};">● LOW: {severity_counts["Low"]}</span>
                    </div>
                </div>
            """)

        else:

            st.html(f"""
                <div style="
                    height:350px;
                    display:flex;
                    flex-direction:column;
                    justify-content:center;
                    align-items:center;
                    background:linear-gradient(145deg, {card_bg}, rgba(255,107,131,0.06));
                    border:1px solid {border_color};
                    border-top:0;
                    border-radius:0 0 12px 12px;
                    color:{muted_color};
                    text-align:center;
                    box-shadow:inset 0 0 35px rgba(255,107,131,0.04);
                ">
                    <div style="
                        font-size:38px;
                        color:{high_color};
                        text-shadow:0 0 18px {high_color};
                    ">◉</div>
                    <div style="
                        font-family:'Space Grotesk',sans-serif;
                        font-size:15px;
                        color:{text_color};
                        margin-top:12px;
                    ">Severity data unavailable</div>
                    <div style="
                        font-family:'DM Mono',monospace;
                        font-size:9px;
                        letter-spacing:1px;
                        margin-top:7px;
                    ">AWAITING CLASSIFIED INDICATORS</div>
                </div>
            """)

    # =========================================
    # SEVEN-DAY ACTIVITY — HOLOGRAPHIC TIMELINE
    # =========================================

    with chart_col4:

        st.html(f"""
            <div style="
                padding:16px 17px;
                border:1px solid {border_color};
                border-radius:12px 12px 0 0;
                background:linear-gradient(135deg, {card_bg}, rgba(53,214,232,0.07));
                border-bottom:2px solid {accent_color};
                box-shadow:0 0 15px rgba(53,214,232,0.12);
            ">
                <div style="
                    font-family:'Space Grotesk',sans-serif;
                    font-size:18px;
                    font-weight:700;
                    color:{text_color};
                ">
                    Investigation Activity
                </div>
                <div style="
                    font-family:'DM Mono',monospace;
                    font-size:9px;
                    letter-spacing:1.5px;
                    color:{accent_color};
                    margin-top:6px;
                    text-shadow:0 0 9px {accent_color};
                ">
                    ◈ SEVEN-DAY ACTIVITY MONITOR
                </div>
            </div>
        """)

        if history:

            activity_data = pd.DataFrame(history)

            activity_data["timestamp"] = pd.to_datetime(
                activity_data["timestamp"],
                errors="coerce"
            )

            activity_data = activity_data.dropna(
                subset=["timestamp"]
            )

            today = pd.Timestamp.now().normalize()

            date_range = pd.date_range(
                end=today,
                periods=7,
                freq="D"
            )

            activity_data["date"] = (
                activity_data["timestamp"].dt.normalize()
            )

            daily_counts = (
                activity_data.groupby("date")
                .size()
                .reindex(date_range, fill_value=0)
                .rename("Investigations")
                .reset_index()
            )

            daily_counts.columns = [
                "Date",
                "Investigations"
            ]

            daily_counts["Date"] = (
                daily_counts["Date"].dt.strftime("%d %b")
            )

            trend_fig = px.area(
                daily_counts,
                x="Date",
                y="Investigations"
            )

            trend_fig.update_traces(
                mode="lines+markers",
                line=dict(
                    color=accent_color,
                    width=3.5,
                    shape="spline"
                ),
                marker=dict(
                    size=10,
                    color=accent_color,
                    symbol="circle",
                    line=dict(
                        color="#FFFFFF",
                        width=1.5
                    )
                ),
                fill="tozeroy",
                fillcolor="rgba(53,214,232,0.13)",
                hovertemplate=(
                    "<b>%{x}</b><br>"
                    "INVESTIGATIONS: %{y}"
                    "<extra></extra>"
                )
            )

            trend_fig.update_layout(
                **chart_layout,
                height=350,
                xaxis=dict(
                    title="TIMELINE",
                    tickfont=dict(
                        family="DM Mono",
                        size=9,
                        color=muted_color
                    ),
                    title_font=dict(
                        family="DM Mono",
                        size=9,
                        color=accent_color
                    ),
                    type="category",
                    showgrid=False,
                    zeroline=False
                ),
                yaxis=dict(
                    title="INVESTIGATIONS",
                    tickfont=dict(
                        family="DM Mono",
                        size=9,
                        color=muted_color
                    ),
                    title_font=dict(
                        family="DM Mono",
                        size=9,
                        color=accent_color
                    ),
                    gridcolor="rgba(53,214,232,0.13)",
                    rangemode="tozero",
                    dtick=1
                ),
                hovermode="x unified",
                margin=dict(
                    t=30,
                    b=55,
                    l=45,
                    r=25
                ),
                hoverlabel=dict(
                    bgcolor="#172437",
                    bordercolor=accent_color,
                    font=dict(
                        family="DM Mono",
                        color="#F3F0E8",
                        size=11
                    )
                )
            )

            st.plotly_chart(
                trend_fig,
                use_container_width=True,
                config={"displayModeBar": False}
            )

            total_seven_days = int(
                daily_counts["Investigations"].sum()
            )

            busiest_day = daily_counts.loc[
                daily_counts["Investigations"].idxmax()
            ]

            summary_col1, summary_col2 = st.columns(2)

            with summary_col1:

                st.html(f"""
                    <div style="
                        padding:13px 14px;
                        background:linear-gradient(135deg, {card_bg}, rgba(53,214,232,0.09));
                        border:1px solid rgba(53,214,232,0.28);
                        border-radius:10px;
                        box-shadow:inset 0 0 18px rgba(53,214,232,0.04);
                    ">
                        <div style="
                            font-family:'DM Mono',monospace;
                            font-size:9px;
                            letter-spacing:1px;
                            color:{muted_color};
                        ">INVESTIGATIONS / 7 DAYS</div>
                        <div style="
                            font-family:'Space Grotesk',sans-serif;
                            font-size:25px;
                            font-weight:700;
                            color:{accent_color};
                            margin-top:7px;
                            text-shadow:0 0 12px {accent_color};
                        ">{total_seven_days}</div>
                        <div style="
                            font-family:'DM Mono',monospace;
                            font-size:8px;
                            color:{muted_color};
                            margin-top:4px;
                        ">WEEKLY ACTIVITY</div>
                    </div>
                """)

            with summary_col2:

                st.html(f"""
                    <div style="
                        padding:13px 14px;
                        background:linear-gradient(135deg, {card_bg}, rgba(155,107,255,0.09));
                        border:1px solid rgba(155,107,255,0.30);
                        border-radius:10px;
                        box-shadow:inset 0 0 18px rgba(155,107,255,0.04);
                    ">
                        <div style="
                            font-family:'DM Mono',monospace;
                            font-size:9px;
                            letter-spacing:1px;
                            color:{muted_color};
                        ">BUSIEST DAY</div>
                        <div style="
                            font-family:'Space Grotesk',sans-serif;
                            font-size:25px;
                            font-weight:700;
                            color:{secondary_color};
                            margin-top:7px;
                            text-shadow:0 0 12px {secondary_color};
                        ">{busiest_day["Date"]}</div>
                        <div style="
                            font-family:'DM Mono',monospace;
                            font-size:8px;
                            color:{muted_color};
                            margin-top:4px;
                        ">{int(busiest_day["Investigations"])} INVESTIGATIONS</div>
                    </div>
                """)

        else:

            st.html(f"""
                <div style="
                    height:350px;
                    display:flex;
                    flex-direction:column;
                    justify-content:center;
                    align-items:center;
                    background:linear-gradient(145deg, {card_bg}, rgba(53,214,232,0.06));
                    border:1px solid {border_color};
                    border-top:0;
                    border-radius:0 0 12px 12px;
                    color:{muted_color};
                    text-align:center;
                    box-shadow:inset 0 0 35px rgba(53,214,232,0.04);
                ">
                    <div style="
                        font-size:38px;
                        color:{accent_color};
                        text-shadow:0 0 18px {accent_color};
                    ">⌁</div>
                    <div style="
                        font-family:'Space Grotesk',sans-serif;
                        font-size:15px;
                        color:{text_color};
                        margin-top:12px;
                    ">No activity recorded</div>
                    <div style="
                        font-family:'DM Mono',monospace;
                        font-size:9px;
                        letter-spacing:1px;
                        margin-top:7px;
                    ">AWAITING ACTIVITY DATA</div>
                </div>
            """)

    # -----------------------------------------
    # FOOTER — AURELIA INTELLIGENCE TERMINAL
    # -----------------------------------------

    st.html(f"""
        <div style="
            margin-top:32px;
            padding:17px 5px;
            border-top:1px solid rgba(53,214,232,0.25);
            display:flex;
            justify-content:space-between;
            align-items:center;
            flex-wrap:wrap;
            gap:10px;
            font-family:'DM Mono',monospace;
            font-size:9px;
            letter-spacing:1.3px;
            color:{muted_color};
        ">
            <span>
                AURELIA <span style="color:{secondary_color};">/</span>
                THREAT INTELLIGENCE
            </span>

            <span style="
                color:{accent_color};
                text-shadow:0 0 10px {accent_color};
            ">
                ◈ ANALYTICS ENGINE OPERATIONAL
            </span>
        </div>
    """)




# =========================================================
# PAGE 4 — INVESTIGATION REPORTS
# AURELIA / HOLOGRAPHIC CASE ARCHIVE
# =========================================================

elif page == "Investigation Reports":

    # -----------------------------------------
    # THEME CONFIGURATION
    # -----------------------------------------

    current_theme = st.session_state.get("theme", "dark")
    is_dark = current_theme == "dark"

    text_color = "#EAF7FF" if is_dark else "#17263A"
    muted_color = "#91A1B8" if is_dark else "#65758A"
    card_bg = "rgba(12, 24, 43, 0.78)" if is_dark else "rgba(255,255,255,0.82)"
    border_color = "rgba(53, 214, 232, 0.24)" if is_dark else "rgba(32, 145, 170, 0.25)"

    accent_color = "#35D6E8"
    high_color = "#FF557D"
    medium_color = "#B18CFF"
    low_color = "#43E6B0"

    # -----------------------------------------
    # PAGE HEADER
    # -----------------------------------------

    st.html(f"""
        <div style="
            position:relative;
            padding:23px 24px;
            margin-bottom:22px;
            border-radius:16px;
            overflow:hidden;
            background:
                linear-gradient(
                    115deg,
                    rgba(53,214,232,0.12),
                    rgba(12,24,43,0.82) 48%,
                    rgba(167,139,250,0.12)
                );
            border:1px solid {border_color};
            box-shadow:
                0 0 18px rgba(53,214,232,0.10),
                inset 0 0 25px rgba(53,214,232,0.035);
        ">

            <div style="
                font-family:'DM Mono',monospace;
                font-size:9px;
                letter-spacing:2.8px;
                color:{accent_color};
                margin-bottom:10px;
                text-shadow:0 0 10px {accent_color}88;
            ">
                AURELIA / INTELLIGENCE ARCHIVE
            </div>

            <div style="
                font-family:'Space Grotesk',sans-serif;
                font-size:31px;
                font-weight:700;
                color:{text_color};
                line-height:1.2;
                text-shadow:0 0 18px {accent_color}22;
            ">
                Investigation Reports
            </div>

            <div style="
                font-family:'DM Sans',sans-serif;
                font-size:13px;
                color:{muted_color};
                margin-top:9px;
                line-height:1.6;
            ">
                Review, inspect and export previously completed
                email security investigations.
            </div>

            <div style="
                position:absolute;
                right:23px;
                top:25px;
                font-size:29px;
                color:{accent_color};
                opacity:0.75;
                text-shadow:
                    0 0 10px {accent_color},
                    0 0 25px {accent_color};
            ">
                ◈
            </div>

            <div style="
                position:absolute;
                bottom:0;
                left:10%;
                width:80%;
                height:1px;
                background:linear-gradient(
                    90deg,
                    transparent,
                    {accent_color}99,
                    transparent
                );
            "></div>

        </div>
    """)

    history = st.session_state.analysis_history

    # -----------------------------------------
    # INVESTIGATION COUNTS
    # -----------------------------------------

    total_reports = len(history)

    high_reports = sum(
        1 for report in history
        if report.get("risk") == "High"
    )

    medium_reports = sum(
        1 for report in history
        if report.get("risk") == "Medium"
    )

    low_reports = sum(
        1 for report in history
        if report.get("risk") == "Low"
    )

    # -----------------------------------------
    # HOLOGRAPHIC SUMMARY CARDS
    # -----------------------------------------

    st.html(f"""
        <div style="
            font-family:'DM Mono',monospace;
            font-size:10px;
            letter-spacing:2px;
            color:{muted_color};
            margin-bottom:13px;
        ">
            ◈ ARCHIVE STATISTICS / LIVE RECORDS
        </div>
    """)

    report_kpis = [
        ("TOTAL REPORTS", total_reports, accent_color, "◈"),
        ("HIGH RISK", high_reports, high_color, "▲"),
        ("MEDIUM RISK", medium_reports, medium_color, "◆"),
        ("LOW RISK", low_reports, low_color, "●")
    ]

    report_kpi_html = """
    <div style="
        display:grid;
        grid-template-columns:repeat(4,minmax(0,1fr));
        gap:13px;
        width:100%;
        margin-bottom:24px;
    ">
    """

    for label, value, color, symbol in report_kpis:

        percentage = min(
            100,
            value / max(total_reports, 1) * 100
        )

        report_kpi_html += f"""
        <div style="
            position:relative;
            min-width:0;
            padding:17px 15px;
            border-radius:14px;
            overflow:hidden;
            background:
                linear-gradient(
                    145deg,
                    {color}13,
                    rgba(12,24,43,0.72) 65%,
                    {color}08
                );
            border:1px solid {color}55;
            border-top:2px solid {color};
            box-shadow:
                0 0 13px {color}18,
                inset 0 0 18px {color}08;
            backdrop-filter:blur(12px);
        ">

            <div style="
                display:flex;
                justify-content:space-between;
                align-items:center;
                gap:5px;
            ">
                <div style="
                    font-family:'DM Mono',monospace;
                    font-size:9px;
                    letter-spacing:1px;
                    color:{muted_color};
                ">
                    {label}
                </div>

                <div style="
                    font-size:16px;
                    color:{color};
                    text-shadow:0 0 12px {color};
                ">
                    {symbol}
                </div>
            </div>

            <div style="
                font-family:'Space Grotesk',sans-serif;
                font-size:32px;
                font-weight:700;
                color:{text_color};
                margin-top:12px;
                text-shadow:0 0 14px {color}55;
            ">
                {value}
            </div>

            <div style="
                height:3px;
                background:{color}22;
                border-radius:10px;
                margin-top:13px;
                overflow:hidden;
            ">
                <div style="
                    height:100%;
                    width:{percentage}%;
                    background:linear-gradient(
                        90deg,
                        {color}88,
                        {color},
                        #FFFFFF
                    );
                    box-shadow:0 0 10px {color};
                    border-radius:10px;
                "></div>
            </div>

        </div>
        """

    report_kpi_html += "</div>"

    st.html(report_kpi_html)

    # -----------------------------------------
    # INVESTIGATION SEARCH
    # -----------------------------------------

    st.html(f"""
        <div style="
            padding:15px 18px;
            margin-bottom:12px;
            border-radius:12px;
            background:{card_bg};
            border:1px solid {border_color};
            border-left:3px solid {accent_color};
            box-shadow:0 0 13px rgba(53,214,232,0.07);
        ">
            <div style="
                font-family:'Space Grotesk',sans-serif;
                font-size:17px;
                font-weight:600;
                color:{text_color};
            ">
                ◈ Investigation Search
            </div>

            <div style="
                font-family:'DM Mono',monospace;
                font-size:9px;
                letter-spacing:1px;
                color:{muted_color};
                margin-top:5px;
            ">
                LOCATE PREVIOUSLY GENERATED CASE RECORDS
            </div>
        </div>
    """)

    search_col, filter_col = st.columns([1.5, 1])

    with search_col:

        search_query = st.text_input(
            "Search by Report ID",
            placeholder="e.g. AUR-20261224-0001",
            key="investigation_search"
        )

    with filter_col:

        risk_filter = st.selectbox(
            "Filter by Risk Classification",
            ["All", "High", "Medium", "Low"],
            key="investigation_risk_filter"
        )

    # -----------------------------------------
    # FILTER INVESTIGATION HISTORY
    # -----------------------------------------

    filtered_history = [
        report for report in history
        if (
            search_query.strip().lower()
            in report.get("report_id", "").lower()
        )
        and (
            risk_filter == "All"
            or report.get("risk") == risk_filter
        )
    ]

    # -----------------------------------------
    # REPORT ARCHIVE HEADER
    # -----------------------------------------

    st.html(f"""
        <div style="
            display:flex;
            justify-content:space-between;
            align-items:center;
            flex-wrap:wrap;
            gap:10px;
            padding:15px 17px;
            margin-top:18px;
            margin-bottom:15px;
            border-radius:12px;
            background:{card_bg};
            border:1px solid {border_color};
            box-shadow:0 0 12px rgba(53,214,232,0.06);
        ">

            <div>
                <div style="
                    font-family:'Space Grotesk',sans-serif;
                    font-size:17px;
                    font-weight:600;
                    color:{text_color};
                ">
                    Investigation Archive
                </div>

                <div style="
                    font-family:'DM Mono',monospace;
                    font-size:9px;
                    letter-spacing:1px;
                    color:{muted_color};
                    margin-top:5px;
                ">
                    STORED SECURITY ANALYSIS RECORDS
                </div>
            </div>

            <div style="
                font-family:'DM Mono',monospace;
                font-size:10px;
                color:{accent_color};
                padding:7px 11px;
                border:1px solid {accent_color}55;
                border-radius:7px;
                background:{accent_color}10;
                box-shadow:0 0 10px {accent_color}15;
            ">
                {len(filtered_history)} MATCHING RECORDS
            </div>

        </div>
    """)

    # -----------------------------------------
    # DISPLAY INVESTIGATION RECORDS
    # -----------------------------------------

    if history:

        if filtered_history:

            for index, report in enumerate(
                reversed(filtered_history),
                start=1
            ):

                risk = report.get("risk", "Unknown")
                total = report.get("total_indicators", 0)
                timestamp = report.get("timestamp")
                report_id = report.get("report_id", "N/A")
                indicators = report.get("indicators", [])

                if timestamp:

                    if isinstance(timestamp, str):
                        timestamp = datetime.fromisoformat(timestamp)

                    formatted_time = timestamp.strftime(
                        "%d %b %Y | %I:%M:%S %p"
                    )

                else:

                    formatted_time = "Timestamp unavailable"

                risk_color = (
                    high_color if risk == "High"
                    else medium_color if risk == "Medium"
                    else low_color if risk == "Low"
                    else accent_color
                )

                risk_icon = (
                    "▲" if risk == "High"
                    else "◆" if risk == "Medium"
                    else "●" if risk == "Low"
                    else "◈"
                )

                # -----------------------------------------
                # REPORT CARD HEADER
                # -----------------------------------------

                st.html(f"""
                    <div style="
                        display:flex;
                        justify-content:space-between;
                        align-items:center;
                        flex-wrap:wrap;
                        gap:12px;
                        padding:15px 17px;
                        margin-top:13px;
                        margin-bottom:0;
                        border-radius:12px 12px 0 0;
                        background:
                            linear-gradient(
                                110deg,
                                {risk_color}12,
                                rgba(12,24,43,0.80) 60%,
                                {risk_color}06
                            );
                        border:1px solid {risk_color}55;
                        border-bottom:1px solid {risk_color}35;
                        box-shadow:
                            0 0 13px {risk_color}10,
                            inset 0 0 18px {risk_color}06;
                    ">

                        <div style="min-width:0;">
                            <div style="
                                font-family:'DM Mono',monospace;
                                font-size:11px;
                                letter-spacing:1.2px;
                                color:{accent_color};
                                overflow-wrap:anywhere;
                            ">
                                {report_id}
                            </div>

                            <div style="
                                font-family:'DM Sans',sans-serif;
                                font-size:11px;
                                color:{muted_color};
                                margin-top:6px;
                            ">
                                {formatted_time}
                            </div>
                        </div>

                        <div style="
                            font-family:'DM Mono',monospace;
                            font-size:10px;
                            letter-spacing:1px;
                            color:{risk_color};
                            padding:7px 11px;
                            border:1px solid {risk_color}66;
                            border-radius:7px;
                            background:{risk_color}12;
                            box-shadow:0 0 11px {risk_color}20;
                            white-space:nowrap;
                        ">
                            {risk_icon} {risk.upper()} RISK
                        </div>

                    </div>
                """)

                with st.expander(
                    f"OPEN INVESTIGATION RECORD  /  {index}",
                    expanded=False
                ):

                    st.caption(
                        f"Investigation Reference: {report_id}"
                    )

                    col1, col2 = st.columns(2)

                    with col1:

                        st.metric(
                            "Risk Classification",
                            risk
                        )

                    with col2:

                        st.metric(
                            "Total Indicators",
                            total
                        )

                    # -----------------------------------------
                    # DETECTED INDICATORS
                    # -----------------------------------------

                    st.html(f"""
                        <div style="
                            font-family:'Space Grotesk',sans-serif;
                            font-size:15px;
                            font-weight:600;
                            color:{text_color};
                            margin-top:12px;
                            margin-bottom:12px;
                            padding-bottom:9px;
                            border-bottom:1px solid {border_color};
                        ">
                            ◈ Detected Indicators
                        </div>
                    """)

                    if indicators:

                        for item in indicators:

                            category = item.get(
                                "category",
                                "Uncategorized"
                            )

                            severity = item.get(
                                "severity",
                                "Unknown"
                            )

                            indicator_text = item.get(
                                "indicator",
                                "No description available."
                            )

                            severity_color = (
                                high_color if severity == "High"
                                else medium_color if severity == "Medium"
                                else low_color if severity == "Low"
                                else accent_color
                            )

                            st.html(f"""
                                <div style="
                                    padding:12px 14px;
                                    margin-bottom:9px;
                                    border-radius:9px;
                                    background:{card_bg};
                                    border:1px solid {border_color};
                                    border-left:3px solid {severity_color};
                                    box-shadow:0 0 10px {severity_color}09;
                                ">

                                    <div style="
                                        display:flex;
                                        justify-content:space-between;
                                        align-items:center;
                                        flex-wrap:wrap;
                                        gap:7px;
                                    ">
                                        <div style="
                                            font-family:'DM Sans',sans-serif;
                                            font-size:13px;
                                            font-weight:600;
                                            color:{text_color};
                                        ">
                                            {html.escape(str(category))}
                                        </div>

                                        <div style="
                                            font-family:'DM Mono',monospace;
                                            font-size:9px;
                                            letter-spacing:1px;
                                            color:{severity_color};
                                        ">
                                            {html.escape(str(severity)).upper()}
                                        </div>
                                    </div>

                                    <div style="
                                        font-family:'DM Sans',sans-serif;
                                        font-size:12px;
                                        line-height:1.6;
                                        color:{muted_color};
                                        margin-top:8px;
                                        overflow-wrap:anywhere;
                                    ">
                                        {html.escape(str(indicator_text))}
                                    </div>

                                </div>
                            """)

                    else:

                        st.info(
                            "No indicators matched the current "
                            "detection rules."
                        )

                    # -----------------------------------------
                    # PDF REPORT EXPORT
                    # -----------------------------------------

                    st.html(f"""
                        <div style="
                            font-family:'Space Grotesk',sans-serif;
                            font-size:15px;
                            font-weight:600;
                            color:{text_color};
                            margin-top:22px;
                            margin-bottom:12px;
                            padding-bottom:9px;
                            border-bottom:1px solid {border_color};
                        ">
                            ◈ Export Investigation Report
                        </div>
                    """)

                    with tempfile.NamedTemporaryFile(
                        delete=False,
                        suffix=".pdf"
                    ) as temp_file:

                        pdf_path = temp_file.name

                    try:

                        generate_report(report, pdf_path)

                        with open(pdf_path, "rb") as pdf_file:
                            pdf_bytes = pdf_file.read()

                    finally:

                        if os.path.exists(pdf_path):
                            os.unlink(pdf_path)

                    st.download_button(
                        label="◈  Download PDF Report",
                        data=pdf_bytes,
                        file_name=(
                            f"AURELIA_Investigation_Report_{report_id}.pdf"
                        ),
                        mime="application/pdf",
                        key=f"download_report_{report_id}",
                        use_container_width=True
                    )

        else:

            st.html(f"""
                <div style="
                    padding:20px;
                    margin-top:12px;
                    border-radius:12px;
                    background:{card_bg};
                    border:1px solid {border_color};
                    border-left:3px solid {medium_color};
                    box-shadow:0 0 14px {medium_color}12;
                    font-family:'DM Sans',sans-serif;
                    font-size:13px;
                    line-height:1.7;
                    color:{text_color};
                ">
                    ◈ No investigations match your search or
                    selected risk classification.

                    <div style="
                        font-family:'DM Mono',monospace;
                        font-size:9px;
                        letter-spacing:1px;
                        color:{muted_color};
                        margin-top:7px;
                    ">
                        TRY ANOTHER REPORT ID OR RISK FILTER
                    </div>
                </div>
            """)

    else:

        st.html(f"""
            <div style="
                padding:28px 20px;
                margin-top:12px;
                text-align:center;
                border-radius:14px;
                background:{card_bg};
                border:1px dashed {accent_color}66;
                box-shadow:0 0 18px {accent_color}10;
            ">

                <div style="
                    font-size:30px;
                    color:{accent_color};
                    text-shadow:0 0 15px {accent_color};
                ">
                    ◈
                </div>

                <div style="
                    font-family:'Space Grotesk',sans-serif;
                    font-size:17px;
                    font-weight:600;
                    color:{text_color};
                    margin-top:10px;
                ">
                    Archive Currently Empty
                </div>

                <div style="
                    font-family:'DM Sans',sans-serif;
                    font-size:12px;
                    color:{muted_color};
                    margin-top:7px;
                    line-height:1.6;
                ">
                    Analyse an email to generate your first
                    investigation report.
                </div>

            </div>
        """)








# =========================================================
# PAGE 5 — GMAIL INTEGRATION
# =========================================================

elif page == "Gmail Integration":

    st.markdown("## Gmail Intelligence Gateway")

    st.caption(
        "Connect your Gmail inbox, inspect selected messages, "
        "and automatically monitor incoming emails for preliminary "
        "security indicators."
    )

    # -----------------------------------------------------
    # HIGH-CONTRAST GMAIL STATUS STYLING
    # -----------------------------------------------------

    st.markdown("""
    <style>
/* =========================================
   AURELIA GMAIL — DARK MODE ALERT FIX
   ========================================= */

/* Custom Gmail status cards */
.gmail-status-card {
    background: linear-gradient(
        120deg,
        rgba(12, 28, 48, 0.98),
        rgba(30, 20, 55, 0.96)
    ) !important;
    border: 1px solid rgba(0, 225, 255, 0.45);
    border-radius: 12px;
    padding: 16px 18px;
    margin: 5px 0 12px 0;
    box-shadow: 0 0 14px rgba(0, 225, 255, 0.10);
    color: #EAF4FF !important;
}

.gmail-status-title {
    color: #F1FAFF !important;
    font-size: 15px;
    font-weight: 700;
    letter-spacing: 1px;
    margin-bottom: 7px;
}

.gmail-status-description {
    color: #C4D5E8 !important;
    font-size: 13px;
    line-height: 1.6;
}

.gmail-status-active {
    color: #54F5D2 !important;
    font-weight: 700;
}

.gmail-status-inactive {
    color: #FFD27A !important;
    font-weight: 700;
}

.gmail-section-caption {
    color: #B9C9DE !important;
}

/* =========================================
   FORCE DARK BACKGROUND ON STREAMLIT ALERTS
   ========================================= */

.stApp [data-testid="stAlert"],
.stApp [data-testid="stAlert"] > div,
.stApp [data-testid="stAlert"] > div > div {
    background-color: #142238 !important;
    color: #EAF4FF !important;
    border-color: rgba(0, 217, 255, 0.35) !important;
}

/* Force readable text at every nested level */
.stApp [data-testid="stAlert"] p,
.stApp [data-testid="stAlert"] span,
.stApp [data-testid="stAlert"] div,
.stApp [data-testid="stAlert"] label {
    color: #EAF4FF !important;
}

/* Success alerts */
.stApp [data-testid="stAlert"][kind="success"],
.stApp [data-testid="stAlert"]:has(svg[data-testid="stSuccessIcon"]) {
    background-color: #10352F !important;
    border-color: #54F5D2 !important;
}

/* Warning alerts */
.stApp [data-testid="stAlert"]:has(svg[data-testid="stWarningIcon"]) {
    background-color: #382D19 !important;
    border-color: #FFD27A !important;
}

/* Error alerts */
.stApp [data-testid="stAlert"]:has(svg[data-testid="stErrorIcon"]) {
    background-color: #3B202B !important;
    border-color: #FF7895 !important;
}

/* Info alerts */
.stApp [data-testid="stAlert"]:has(svg[data-testid="stInfoIcon"]) {
    background-color: #142B48 !important;
    border-color: #00D9FF !important;
}

/* =========================================
   METRICS
   ========================================= */

.stApp [data-testid="stMetricLabel"] {
    color: #C4D5E8 !important;
}

.stApp [data-testid="stMetricValue"] {
    color: #F1FAFF !important;
}

/* =========================================
   CAPTIONS
   ========================================= */

.stApp [data-testid="stCaptionContainer"] p {
    color: #B9C9DE !important;
}

/* =========================================
   DISABLED BUTTONS
   ========================================= */

.stApp .stButton button:disabled {
    background-color: #142238 !important;
    color: #C4D5E8 !important;
    border: 1px solid rgba(0, 217, 255, 0.3) !important;
    opacity: 1 !important;
}

.stApp .stButton button:disabled p,
.stApp .stButton button:disabled span {
    color: #C4D5E8 !important;
}

/* =========================================
   EXPANDERS
   ========================================= */

.stApp [data-testid="stExpander"] {
    border-color: rgba(0, 217, 255, 0.25) !important;
}

.stApp [data-testid="stExpander"] summary,
.stApp [data-testid="stExpander"] summary p {
    color: #EAF4FF !important;
}
</style>
    """, unsafe_allow_html=True)

    st.markdown("---")

    # -----------------------------------------------------
    # SESSION STATE INITIALIZATION
    # -----------------------------------------------------

    session_defaults = {
        "gmail_service": None,
        "gmail_profile": None,
        "gmail_messages": [],
        "gmail_selected_email": None,
        "gmail_monitoring_count": 0,
        "gmail_monitoring_last_scan": None,
        "gmail_monitoring_error": None,
        "gmail_last_analysis": None
    }

    for key, default_value in session_defaults.items():

        if key not in st.session_state:
            st.session_state[key] = default_value

    # -----------------------------------------------------
    # HELPER — FORMAT TIMESTAMP
    # -----------------------------------------------------

    def format_gmail_timestamp(value):

        if not value:
            return "Unavailable"

        if isinstance(value, datetime):
            return value.strftime("%d %b %Y, %I:%M:%S %p")

        try:

            return datetime.fromisoformat(
                str(value)
            ).strftime("%d %b %Y, %I:%M:%S %p")

        except (ValueError, TypeError):

            return str(value)

    # -----------------------------------------------------
    # CONNECTION STATUS
    # -----------------------------------------------------

    connection_col, action_col = st.columns([2, 1])

    with connection_col:

        if st.session_state.gmail_service:

            connected_email = (
                st.session_state.gmail_profile or {}
            ).get("emailAddress", "Unknown")

            st.markdown(
                f"""
                <div class="gmail-status-card">
                    <div class="gmail-status-title">
                        <span class="gmail-status-active">
                            ● GMAIL CONNECTION ACTIVE
                        </span>
                    </div>
                    <div class="gmail-status-description">
                        Connected account: {connected_email}
                    </div>
                </div>
                """,
                unsafe_allow_html=True
            )

        else:

            st.markdown(
                """
                <div class="gmail-status-card">
                    <div class="gmail-status-title">
                        <span class="gmail-status-inactive">
                            ○ GMAIL CONNECTION NOT ESTABLISHED
                        </span>
                    </div>
                    <div class="gmail-status-description">
                        Connect your Google account to access your inbox.
                    </div>
                </div>
                """,
                unsafe_allow_html=True
            )

    with action_col:

        if st.button(
            "CONNECT TO GMAIL",
            use_container_width=True,
            type="primary",
            key="gmail_connect_button"
        ):

            try:

                with st.spinner("Authenticating with Google..."):

                    service = authenticate_gmail()
                    profile = get_gmail_profile(service)

                    st.session_state.gmail_service = service
                    st.session_state.gmail_profile = profile

                st.success("Gmail connected successfully!")
                st.rerun()

            except Exception as error:

                st.error(
                    f"Gmail connection failed: {error}"
                )

    # =====================================================
    # AUTOMATIC MONITORING AND DASHBOARD
    # =====================================================

    if st.session_state.gmail_service:

        monitoring_active = (
            get_gmail_monitoring_setting(
                "monitoring_active",
                "false"
            ) == "true"
        )

        # -------------------------------------------------
        # MONITORING CONTROLS
        # -------------------------------------------------

        st.markdown("---")
        st.markdown("### ◈ AURELIA Live Email Monitoring")

        st.caption(
            "Periodically checks Gmail for newly received inbox "
            "messages and runs AURELIA's rule-based analyzer."
        )

        monitor_col1, monitor_col2 = st.columns(2)

        with monitor_col1:

            if not monitoring_active:

                if st.button(
                    "▶ START MONITORING",
                    type="primary",
                    use_container_width=True,
                    key="gmail_start_monitoring"
                ):

                    try:

                        with st.spinner(
                            "Establishing monitoring baseline..."
                        ):

                            baseline_id = get_gmail_history_id(
                                st.session_state.gmail_service
                            )

                            set_gmail_monitoring_setting(
                                "history_id",
                                str(baseline_id)
                            )

                            set_gmail_monitoring_setting(
                                "monitoring_active",
                                "true"
                            )

                            st.session_state.gmail_monitoring_count = 0
                            st.session_state.gmail_monitoring_error = None
                            st.session_state.gmail_monitoring_last_scan = None

                        st.success(
                            "Monitoring activated. Only messages received "
                            "after this baseline will be considered."
                        )

                        st.rerun()

                    except Exception as error:

                        st.error(
                            f"Could not start monitoring: {error}"
                        )

            else:

                st.button(
                    "● MONITORING ACTIVE",
                    disabled=True,
                    use_container_width=True,
                    key="gmail_monitoring_active_button"
                )

        with monitor_col2:

            if monitoring_active:

                if st.button(
                    "■ STOP MONITORING",
                    use_container_width=True,
                    key="gmail_stop_monitoring"
                ):

                    set_gmail_monitoring_setting(
                        "monitoring_active",
                        "false"
                    )

                    st.success("Email monitoring stopped.")
                    st.rerun()

            else:

                st.button(
                    "○ MONITORING STOPPED",
                    disabled=True,
                    use_container_width=True,
                    key="gmail_monitoring_stopped_button"
                )

        monitoring_active = (
            get_gmail_monitoring_setting(
                "monitoring_active",
                "false"
            ) == "true"
        )

        # -------------------------------------------------
        # MONITORING STATUS CARD
        # -------------------------------------------------

        if monitoring_active:

            st.markdown(
                """
                <div class="gmail-status-card">
                    <div class="gmail-status-title">
                        <span class="gmail-status-active">
                            ● AUTOMATIC MONITORING IS ACTIVE
                        </span>
                    </div>
                    <div class="gmail-status-description">
                        Polling interval: 30 seconds<br>
                        Scope: New inbox messages only<br>
                        Monitoring runs while the AURELIA application
                        remains open.
                    </div>
                </div>
                """,
                unsafe_allow_html=True
            )

        else:

            st.markdown(
                """
                <div class="gmail-status-card">
                    <div class="gmail-status-title">
                        <span class="gmail-status-inactive">
                            ○ MONITORING STOPPED
                        </span>
                    </div>
                    <div class="gmail-status-description">
                        Monitoring is currently inactive.
                        Start monitoring to establish a new-message
                        baseline. Existing inbox messages will not be
                        automatically analyzed.
                    </div>
                </div>
                """,
                unsafe_allow_html=True
            )

        # =================================================
        # PERIODIC MONITORING ENGINE WITH SCAN HISTORY
        # =================================================

        @st.fragment(run_every="30s")
        def gmail_monitoring_engine():

            active = (
                get_gmail_monitoring_setting(
                    "monitoring_active",
                    "false"
                ) == "true"
            )

            if not active:
                return

            service = st.session_state.get(
                "gmail_service"
            )

            history_id = get_gmail_monitoring_setting(
                "history_id",
                ""
            )

            if service is None or not history_id:

                st.warning(
                    "Monitoring cannot continue because the Gmail "
                    "connection or monitoring baseline is unavailable."
                )

                return

            # ---------------------------------------------
            # INITIALIZE SCAN VARIABLES
            # ---------------------------------------------

            scan_id = None

            discovered_count = 0
            analyzed_count = 0
            duplicate_count = 0
            skipped_count = 0

            scan_status = "Failed"

            try:

                # -----------------------------------------
                # CREATE PERSISTENT SCAN RECORD
                # -----------------------------------------

                scan_id = start_gmail_monitoring_scan()

                # -----------------------------------------
                # FETCH NEW INBOX MESSAGES
                # -----------------------------------------

                monitoring_result = get_new_inbox_messages(
                    service,
                    history_id
                )

                new_messages = monitoring_result.get(
                    "messages",
                    []
                )

                latest_history_id = monitoring_result.get(
                    "history_id",
                    history_id
                )

                discovered_count = len(new_messages)

                # -----------------------------------------
                # ANALYZE NEW EMAILS
                # -----------------------------------------

                for email in new_messages:

                    message_id = email.get("id")

                    if not message_id:

                        skipped_count += 1
                        continue

                    # Persistent duplicate protection.

                    if is_gmail_message_processed(message_id):

                        increment_gmail_duplicate_count()

                        duplicate_count += 1
                        continue

                    email_content = (
                        email.get("body", "")
                        or email.get("snippet", "")
                    )

                    if not isinstance(email_content, str):

                        skipped_count += 1
                        continue

                    if not email_content.strip():

                        skipped_count += 1
                        continue

                    # -------------------------------------
                    # RUN AURELIA ANALYZER
                    # -------------------------------------

                    result = analyze_email(
                        email_content
                    )

                    analysis_timestamp = datetime.now()

                    report_id = generate_report_id()

                    new_investigation = {

                        "report_id": report_id,

                        "risk": result["risk"],

                        "total_indicators": result["total_indicators"],

                        "timestamp": analysis_timestamp,

                        "indicators": result["indicators"].copy()

                    }

                    # -------------------------------------
                    # SAVE WITH DATABASE DUPLICATE CHECK
                    # -------------------------------------

                    saved = save_gmail_investigation(
                        new_investigation,
                        message_id
                    )

                    if saved:

                        st.session_state.analysis_history.append(
                            new_investigation
                        )

                        analyzed_count += 1

                    else:

                        # Another operation may have saved this
                        # message between the initial check and save.

                        increment_gmail_duplicate_count()

                        duplicate_count += 1

                # -----------------------------------------
                # UPDATE HISTORY CURSOR AFTER SUCCESSFUL
                # PROCESSING ONLY
                # -----------------------------------------

                set_gmail_monitoring_setting(
                    "history_id",
                    str(latest_history_id)
                )

                # -----------------------------------------
                # COMPLETE PERSISTENT SCAN RECORD
                # -----------------------------------------

                scan_status = "Completed"

                complete_gmail_monitoring_scan(
                    scan_id,
                    discovered_count=discovered_count,
                    analyzed_count=analyzed_count,
                    duplicate_count=duplicate_count,
                    status=scan_status
                )

                st.session_state.gmail_monitoring_count += analyzed_count

                st.session_state.gmail_monitoring_last_scan = datetime.now()

                st.session_state.gmail_monitoring_error = None

                # -----------------------------------------
                # MONITORING METRICS
                # -----------------------------------------

                st.markdown("#### Current Monitoring Cycle")

                metric_col1, metric_col2, metric_col3 = st.columns(3)

                with metric_col1:

                    st.metric(
                        "New Investigations",
                        st.session_state.gmail_monitoring_count
                    )

                with metric_col2:

                    st.metric(
                        "Emails Discovered",
                        discovered_count
                    )

                with metric_col3:

                    st.metric(
                        "Emails Analyzed",
                        analyzed_count
                    )

                st.caption(
                    "Last successful scan: "
                    + format_gmail_timestamp(
                        st.session_state.gmail_monitoring_last_scan
                    )
                )

                if duplicate_count:

                    st.caption(
                        f"Duplicate messages prevented this scan: "
                        f"{duplicate_count}"
                    )

                if skipped_count:

                    st.caption(
                        f"Messages skipped because readable content "
                        f"was unavailable: {skipped_count}"
                    )

                if analyzed_count:

                    st.success(
                        f"{analyzed_count} new email investigation(s) "
                        "saved successfully."
                    )

                elif not new_messages:

                    st.info(
                        "Monitoring active. No new inbox messages detected."
                    )

                else:

                    st.info(
                        "Scan completed. No new investigations were saved."
                    )

            except Exception as error:

                # -----------------------------------------
                # HANDLE EXPIRED GMAIL HISTORY
                # -----------------------------------------

                if is_history_id_expired(error):

                    set_gmail_monitoring_setting(
                        "monitoring_active",
                        "false"
                    )

                    st.session_state.gmail_monitoring_error = (
                        "Gmail history expired. Monitoring was stopped."
                    )

                    error_message = (
                        "Gmail monitoring history expired. "
                        "A fresh baseline is required."
                    )

                    st.error(error_message)

                else:

                    error_message = str(error)

                    st.session_state.gmail_monitoring_error = error_message

                    st.error(
                        f"Monitoring encountered an error: {error_message}"
                    )

                # -----------------------------------------
                # RECORD FAILED OR PARTIAL SCAN
                # -----------------------------------------

                if scan_id is not None:

                    try:

                        if analyzed_count > 0 or duplicate_count > 0:
                            scan_status = "Partial"
                        else:
                            scan_status = "Failed"

                        complete_gmail_monitoring_scan(
                            scan_id,
                            discovered_count=discovered_count,
                            analyzed_count=analyzed_count,
                            duplicate_count=duplicate_count,
                            status=scan_status,
                            error_message=error_message[:1000]
                        )

                    except Exception as history_error:

                        st.error(
                            "Could not save scan failure details: "
                            f"{history_error}"
                        )

                st.caption(
                    "The Gmail history cursor was not advanced after "
                    "this failed scan. Unfinished messages can be retried."
                )

        if monitoring_active:

            gmail_monitoring_engine()

        # =================================================
        # MONITORING INTELLIGENCE DASHBOARD
        # =================================================

        @st.fragment(run_every="30s")
        def render_gmail_dashboard():

            st.markdown("---")
            st.markdown("### ◈ Monitoring Intelligence")

            st.caption("GMAIL SECURITY ANALYTICS")

            analytics = get_gmail_monitoring_analytics()

            duplicate_total = get_gmail_duplicate_count()

            active_now = (
                get_gmail_monitoring_setting(
                    "monitoring_active",
                    "false"
                ) == "true"
            )

            # ---------------------------------------------
            # DASHBOARD STATUS
            # ---------------------------------------------

            status_col, duplicate_col = st.columns(2)

            with status_col:

                if active_now:
                    st.success("● MONITORING ACTIVE")
                else:
                    st.warning("○ MONITORING STOPPED")

            with duplicate_col:

                st.metric(
                    "Duplicate Messages Prevented",
                    duplicate_total
                )

            # ---------------------------------------------
            # PRIMARY METRICS
            # ---------------------------------------------

            st.markdown("#### Intelligence Overview")

            metric_col1, metric_col2, metric_col3 = st.columns(3)

            with metric_col1:

                st.metric(
                    "Emails Analyzed",
                    analytics["total_analyzed"]
                )

            with metric_col2:

                st.metric(
                    "Indicators Detected",
                    analytics["total_indicators"]
                )

            with metric_col3:

                st.metric(
                    "Total Investigations",
                    analytics["total_analyzed"]
                )

            # ---------------------------------------------
            # RISK DISTRIBUTION
            # ---------------------------------------------

            st.markdown("---")
            st.markdown("#### Threat Distribution")

            risk_data = analytics["risk_distribution"]

            risk_col1, risk_col2, risk_col3 = st.columns(3)

            with risk_col1:

                st.metric(
                    "HIGH RISK",
                    risk_data.get("High", 0)
                )

            with risk_col2:

                st.metric(
                    "MEDIUM RISK",
                    risk_data.get("Medium", 0)
                )

            with risk_col3:

                st.metric(
                    "LOW RISK",
                    risk_data.get("Low", 0)
                )

            chart_data = {
                "Risk Level": ["High", "Medium", "Low"],
                "Investigations": [
                    risk_data.get("High", 0),
                    risk_data.get("Medium", 0),
                    risk_data.get("Low", 0)
                ]
            }

            risk_chart_df = pd.DataFrame(chart_data)

            st.bar_chart(
                risk_chart_df,
                x="Risk Level",
                y="Investigations",
                use_container_width=True
            )

            # ---------------------------------------------
            # RECENT AUTOMATIC INVESTIGATIONS
            # ---------------------------------------------

            st.markdown("---")
            st.markdown("#### Recent Automatic Investigations")

            recent_investigations = analytics[
                "recent_investigations"
            ]

            if recent_investigations:

                for investigation in recent_investigations:

                    risk = investigation["risk"]

                    risk_icon = {
                        "High": "🔴",
                        "Medium": "🟠",
                        "Low": "🟢"
                    }.get(risk, "⚪")

                    with st.expander(
                        f"{risk_icon} "
                        f"{investigation['report_id']} | {risk} Risk"
                    ):

                        detail_col1, detail_col2 = st.columns(2)

                        with detail_col1:

                            st.write(
                                "**Indicators:** "
                                f"{investigation['total_indicators']}"
                            )

                        with detail_col2:

                            st.write(
                                "**Processed:** "
                                + format_gmail_timestamp(
                                    investigation.get("processed_at")
                                )
                            )

                        st.caption(
                            "Message ID: "
                            + str(
                                investigation.get(
                                    "message_id",
                                    "Unavailable"
                                )
                            )
                        )

                        indicators = investigation.get(
                            "indicators",
                            []
                        )

                        if indicators:

                            st.write("**Detected indicators:**")

                            for indicator in indicators:
                                st.write(f"• {indicator}")

                        else:

                            st.info(
                                "No indicators were detected by the "
                                "current rule-based analyzer."
                            )

            else:

                st.info(
                    "No automatically generated investigations yet."
                )

            # ---------------------------------------------
            # MONITORING ACTIVITY
            # ---------------------------------------------

            st.markdown("---")
            st.markdown("#### Monitoring Activity")

            last_scan = st.session_state.get(
                "gmail_monitoring_last_scan"
            )

            if last_scan:

                st.write(
                    "**Last successful scan:** "
                    + format_gmail_timestamp(last_scan)
                )

            else:

                st.caption(
                    "No successful scan has been recorded in this session."
                )

            last_error = st.session_state.get(
                "gmail_monitoring_error"
            )

            if last_error:

                st.warning(
                    f"Most recent monitoring error: {last_error}"
                )

            st.caption(
                "Investigation analytics are retrieved from the "
                "persistent AURELIA database."
            )

            # =================================================
            # PERSISTENT SCAN HISTORY
            # =================================================

            st.markdown("---")
            st.markdown("### ◈ Persistent Monitoring Scan History")

            st.caption(
                "Historical monitoring records are stored in SQLite "
                "and remain available after application restarts."
            )

            scan_statistics = (
                get_gmail_monitoring_scan_statistics()
            )

            # ---------------------------------------------
            # HISTORICAL SCAN METRICS
            # ---------------------------------------------

            st.markdown("#### Historical Scan Statistics")

            scan_col1, scan_col2, scan_col3, scan_col4 = (
                st.columns(4)
            )

            with scan_col1:

                st.metric(
                    "Total Scans",
                    scan_statistics["total_scans"]
                )

            with scan_col2:

                st.metric(
                    "Emails Discovered",
                    scan_statistics["total_discovered"]
                )

            with scan_col3:

                st.metric(
                    "Emails Analyzed",
                    scan_statistics["total_analyzed"]
                )

            with scan_col4:

                st.metric(
                    "Duplicates",
                    scan_statistics["total_duplicates"]
                )

            # ---------------------------------------------
            # SCAN STATUS DISTRIBUTION
            # ---------------------------------------------

            st.markdown("#### Scan Status Distribution")

            status_distribution = scan_statistics[
                "status_distribution"
            ]

            status_col1, status_col2, status_col3, status_col4 = (
                st.columns(4)
            )

            with status_col1:

                st.metric(
                    "Completed",
                    status_distribution.get("Completed", 0)
                )

            with status_col2:

                st.metric(
                    "Partial",
                    status_distribution.get("Partial", 0)
                )

            with status_col3:

                st.metric(
                    "Failed",
                    status_distribution.get("Failed", 0)
                )

            with status_col4:

                st.metric(
                    "Running",
                    status_distribution.get("Running", 0)
                )

            # ---------------------------------------------
            # RETRIEVE RECENT SCAN HISTORY
            # ---------------------------------------------

            st.markdown("---")
            st.markdown("#### Recent Scan Records")

            scan_history = get_gmail_monitoring_scan_history(
                limit=50
            )

            if scan_history:

                for scan in scan_history:

                    status = scan["status"]

                    status_icon = {
                        "Completed": "🟢",
                        "Partial": "🟠",
                        "Failed": "🔴",
                        "Running": "🔵"
                    }.get(status, "⚪")

                    scan_title = (
                        f"{status_icon} Scan #{scan['scan_id']} "
                        f"| {status} "
                        f"| {format_gmail_timestamp(scan['started_at'])}"
                    )

                    with st.expander(scan_title):

                        detail_col1, detail_col2 = st.columns(2)

                        with detail_col1:

                            st.metric(
                                "Emails Discovered",
                                scan["discovered_count"]
                            )

                            st.metric(
                                "Emails Analyzed",
                                scan["analyzed_count"]
                            )

                        with detail_col2:

                            st.metric(
                                "Duplicates Prevented",
                                scan["duplicate_count"]
                            )

                            st.write(
                                "**Started:** "
                                + format_gmail_timestamp(
                                    scan["started_at"]
                                )
                            )

                            st.write(
                                "**Completed:** "
                                + format_gmail_timestamp(
                                    scan["completed_at"]
                                )
                            )

                        st.write(
                            f"**Status:** {status}"
                        )

                        if scan.get("error_message"):

                            st.error(
                                scan["error_message"]
                            )

                        elif status == "Completed":

                            st.success(
                                "This monitoring cycle completed successfully."
                            )

                        elif status == "Running":

                            st.info(
                                "This scan has not yet received a completion record."
                            )

            else:

                st.info(
                    "No monitoring scan records are available yet."
                )

            st.caption(
                "Showing the 50 most recent scans. "
                "All records are retained in the AURELIA SQLite database."
            )

        render_gmail_dashboard()

    # =====================================================
    # INBOX WORKSPACE
    # =====================================================

    if st.session_state.gmail_service:

        st.markdown("---")
        st.markdown("### Inbox Intelligence")

        refresh_col, count_col = st.columns([1, 2])

        with refresh_col:

            if st.button(
                "↻ REFRESH INBOX",
                use_container_width=True,
                key="gmail_refresh_button"
            ):

                try:

                    with st.spinner("Retrieving inbox messages..."):

                        st.session_state.gmail_messages = get_emails(
                            st.session_state.gmail_service,
                            max_results=20
                        )

                    st.session_state.gmail_selected_email = None

                    st.rerun()

                except Exception as error:

                    st.error(
                        f"Inbox retrieval failed: {error}"
                    )

        with count_col:

            st.metric(
                "Messages Retrieved",
                len(st.session_state.gmail_messages)
            )

        # ---------------------------------------------
        # EMPTY INBOX STATE
        # ---------------------------------------------

        if not st.session_state.gmail_messages:

            st.markdown(
                """
                <div class="gmail-status-card">
                    <div class="gmail-status-title">
                        INBOX WORKSPACE READY
                    </div>
                    <div class="gmail-status-description">
                        Click REFRESH INBOX above to retrieve your
                        latest messages.
                    </div>
                </div>
                """,
                unsafe_allow_html=True
            )

        else:

            # -----------------------------------------
            # INBOX EMAIL SELECTOR
            # -----------------------------------------

            message_options = {}

            for index, message in enumerate(
                st.session_state.gmail_messages
            ):

                sender = message.get("sender", "Unknown")
                subject = message.get("subject", "(No Subject)")
                date = message.get("date", "Unknown")

                display_label = (
                    f"{index + 1}. {subject} | "
                    f"{sender} | {date}"
                )

                message_options[display_label] = message["id"]

            selected_label = st.selectbox(
                "Select an email to inspect",
                list(message_options.keys()),
                key="gmail_email_selector"
            )

            selected_message_id = message_options[selected_label]

            selected_preview = next(
                (
                    message
                    for message in st.session_state.gmail_messages
                    if message["id"] == selected_message_id
                ),
                {}
            )

            if selected_preview:

                st.caption(
                    selected_preview.get(
                        "snippet",
                        "No preview available."
                    )
                )

            # -----------------------------------------
            # LOAD SELECTED EMAIL
            # -----------------------------------------

            if st.button(
                "LOAD SELECTED EMAIL",
                use_container_width=True,
                key="gmail_load_email"
            ):

                try:

                    with st.spinner("Loading selected email..."):

                        email_details = get_email_details(
                            st.session_state.gmail_service,
                            selected_message_id
                        )

                    st.session_state.gmail_selected_email = email_details

                except Exception as error:

                    st.error(
                        f"Could not load email: {error}"
                    )

            # -----------------------------------------
            # EMAIL PREVIEW
            # -----------------------------------------

            email_data = st.session_state.gmail_selected_email

            if email_data:

                st.markdown("---")
                st.markdown("### Selected Message")

                st.text_input(
                    "Sender",
                    value=email_data.get("sender", ""),
                    disabled=True
                )

                st.text_input(
                    "Subject",
                    value=email_data.get("subject", ""),
                    disabled=True
                )

                st.text_input(
                    "Received",
                    value=email_data.get("date", ""),
                    disabled=True
                )

                email_content = (
                    email_data.get("body", "")
                    or email_data.get("snippet", "")
                )

                with st.expander(
                    "VIEW EMAIL CONTENT",
                    expanded=True
                ):

                    st.text(email_content)

                st.caption(
                    "Email content is retrieved for inspection. "
                    "Avoid sharing sensitive message contents."
                )

                # -------------------------------------
                # MANUAL SECURITY ANALYSIS
                # -------------------------------------

                st.markdown("---")
                st.markdown("### Security Inspection")

                if st.button(
                    "⌕ ANALYZE SELECTED EMAIL",
                    type="primary",
                    use_container_width=True,
                    key="gmail_analyze_selected"
                ):

                    if not isinstance(email_content, str) or not email_content.strip():

                        st.warning(
                            "This email does not contain readable "
                            "text to analyze."
                        )

                    else:

                        try:

                            result = analyze_email(email_content)

                            analysis_timestamp = datetime.now()

                            report_id = generate_report_id()

                            new_investigation = {

                                "report_id": report_id,

                                "risk": result["risk"],

                                "total_indicators": result["total_indicators"],

                                "timestamp": analysis_timestamp,

                                "indicators": result["indicators"].copy()

                            }

                            save_investigation(
                                new_investigation
                            )

                            st.session_state.analysis_history.append(
                                new_investigation
                            )

                            st.session_state.gmail_last_analysis = {

                                "result": result,

                                "report_id": report_id,

                                "timestamp": analysis_timestamp,

                                "subject": email_data.get("subject", ""),

                                "sender": email_data.get("sender", ""),

                                "message_id": email_data.get("id")

                            }

                            st.success(
                                f"Investigation saved: {report_id}"
                            )

                        except Exception as error:

                            st.error(
                                f"Email analysis failed: {error}"
                            )

                # -------------------------------------
                # ANALYSIS RESULT
                # -------------------------------------

                latest_gmail_analysis = st.session_state.get(
                    "gmail_last_analysis"
                )

                if (
                    latest_gmail_analysis
                    and latest_gmail_analysis.get("message_id")
                    == email_data.get("id")
                ):

                    result = latest_gmail_analysis["result"]

                    st.markdown("---")
                    st.markdown("### Analysis Result")

                    result_col1, result_col2 = st.columns(2)

                    with result_col1:

                        st.metric(
                            "Risk Classification",
                            result["risk"]
                        )

                    with result_col2:

                        st.metric(
                            "Detected Indicators",
                            result["total_indicators"]
                        )

                    st.caption(
                        f"Report ID: {latest_gmail_analysis['report_id']}"
                    )

                    if result["indicators"]:

                        st.markdown("#### Detected Indicators")

                        for indicator in result["indicators"]:
                            st.write(f"• {indicator}")

                    else:

                        st.info(
                            "No indicators were detected by the "
                            "current rule-based analyzer."
                        )

                    st.caption(
                        "AURELIA provides preliminary rule-based analysis, "
                        "not a definitive phishing determination."
                    )

    else:

        st.info(
            "Connect Gmail above to activate the inbox intelligence workspace."
        )
