# AURELIA — Cybersecurity Intelligence Suite

<p align="center">

**An Intelligent Email Security and Investigation Platform**

A Python-based cybersecurity application designed to analyze email threats, monitor Gmail activity, visualize security indicators, and generate structured investigation reports.

</p>

---

## Overview

AURELIA is a cybersecurity intelligence platform developed using Python and Streamlit. It brings together email security analysis, Gmail integration, threat analytics, and investigation management in a single interactive dashboard.

The platform helps identify suspicious email characteristics through rule-based analysis, automatically monitor incoming Gmail messages while monitoring is enabled, maintain investigation records, and generate downloadable PDF reports.

## Application Screenshots

### Overview Dashboard
![AURELIA Overview](assets/overview.png)

### Email Analysis
![Email Analysis](assets/email_analysis.png)

### Threat Monitoring
![Threat Monitoring](assets/threat.png)

### Threat Analytics
![Threat Analytics](assets/threatanalytics.png)

### Analytics Charts
![Analytics Charts](assets/charts.png)

### Investigation Reports
![Investigation Reports](assets/investigationreports.png)


## Key Features

### 1. Email Analysis
- Analyze email content for preliminary security indicators.
- Identify suspicious links and urgency-related language.
- Detect references to sensitive information, including passwords and OTPs.
- Generate preliminary risk classifications: High, Medium, and Low.

### 2. Gmail Integration
- Authenticate with Gmail using Google OAuth 2.0.
- Connect to Gmail through the Gmail API.
- Retrieve and inspect inbox messages.
- Automatically monitor incoming messages while monitoring is active.
- Prevent duplicate investigations through message tracking.
- Use a configurable monitoring baseline to focus on messages arriving after monitoring starts.

### 3. Threat Analytics
- Visualize investigation and risk distribution.
- Track identified security indicators.
- Review automatically analyzed email activity.
- Monitor investigation trends through dashboard analytics.

### 4. Investigation Management
- Store investigation records using SQLite.
- Generate unique investigation report IDs.
- Maintain persistent investigation history.
- Search and filter investigation records.

### 5. PDF Report Generation
- Generate structured PDF investigation reports.
- Export investigation findings for documentation and review.

### 6. Interactive Dashboard
- Streamlit-based interface.
- Dark and light themes.
- Cybersecurity-inspired visual design.
- Persistent application settings.

---

## Technology Stack

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Streamlit | Interactive web application |
| SQLite | Investigation database |
| Gmail API | Email integration |
| Google OAuth 2.0 | Secure authentication |
| Pandas | Data handling and analytics |
| ReportLab | PDF report generation |
| CSS | Interface styling |
| Git & GitHub | Version control and project hosting |

---

## Project Architecture

```text
AURELIA/
│
├── app.py
│
├── assets/
│   └── styles.css
│
├── modules/
│   ├── __init__.py
│   ├── analyzer.py
│   ├── database.py
│   ├── gmail_connector.py
│   └── report_generator.py
│
├── test_analyzer.py
│
├── .gitignore
│
└── README.md
```

### Core Modules

- **app.py** — Main Streamlit application and dashboard navigation.
- **analyzer.py** — Rule-based email analysis and preliminary risk classification.
- **database.py** — SQLite database operations and investigation persistence.
- **gmail_connector.py** — Gmail API authentication, inbox retrieval, and message integration.
- **report_generator.py** — PDF investigation report generation.
- **styles.css** — Application styling and visual presentation.
- **test_analyzer.py** — Analyzer testing.

---

## Installation and Setup

### Prerequisites

- Python
- Git
- A Google account for optional Gmail integration

### 1. Clone the repository

```bash
git clone https://github.com/AdiSree-08/AURELIA.git
```

### 2. Navigate to the project directory

```bash
cd AURELIA
```

### 3. Create a virtual environment

```bash
python -m venv .venv
```

### 4. Activate the virtual environment

**Windows PowerShell:**

```powershell
.venv\Scripts\Activate.ps1
```

### 5. Install dependencies

```bash
python -m pip install streamlit pandas reportlab google-api-python-client google-auth-httplib2 google-auth-oauthlib
```

### 6. Configure Gmail API (optional)

To use Gmail Integration:

1. Create a project in Google Cloud Console.
2. Enable the Gmail API.
3. Configure OAuth consent and add your account as a test user if the application is in Testing mode.
4. Create a Desktop OAuth client.
5. Place the downloaded OAuth credentials file at:

```text
credentials/credentials.json
```

AURELIA uses the Gmail read-only OAuth scope.

**Important:** Never upload OAuth credentials, access tokens, refresh tokens, or private email data to GitHub.

### 7. Run AURELIA

```bash
streamlit run app.py
```

The application will be available at:

```text
http://localhost:8501
```

---

## Security Considerations and Limitations

AURELIA is an educational and portfolio-oriented cybersecurity project.

- Its email analysis engine uses heuristic and rule-based indicators.
- Risk classifications are preliminary assessments, not verified phishing verdicts.
- The application does not replace professional email security solutions.
- Gmail monitoring operates while the application is running and monitoring is enabled.
- Gmail access uses a read-only permission scope.
- OAuth credentials, tokens, local databases, and application settings should remain excluded from public version control.

Users should independently verify suspicious messages and avoid relying solely on automated classifications.

---

## Future Enhancements

Potential development directions include:

- Machine-learning-based phishing detection.
- Advanced URL and domain reputation analysis.
- Improved email threat intelligence.
- Enhanced investigation visualizations.
- Expanded security reporting.
- More comprehensive automated testing.

---

## Project Information

**Project:** AURELIA — Cybersecurity Intelligence Suite  
**Repository:** [AdiSree-08/AURELIA](https://github.com/AdiSree-08/AURELIA)  
**Category:** Cybersecurity / Python / Email Security

---

<p align="center">

**AURELIA — Turning Email Security Indicators into Actionable Intelligence.**

</p>