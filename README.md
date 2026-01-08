# 🛡️ Cyber Risk Assessment & Threat Intelligence Platform (CRATIP)

A modular, layered cybersecurity platform built using **Python**, **FastAPI**, and **Streamlit** to perform **cyber risk assessment**, **threat intelligence analysis**, and **interactive security visualization**.

---

## 📌 Project Overview

The **Cyber Risk Assessment & Threat Intelligence Platform (CRATIP)** is designed to help organizations and security analysts:

- Identify potential cybersecurity risks  
- Analyze threat intelligence data  
- Understand vulnerabilities and their impact  
- Visualize security posture through an interactive dashboard  

The platform follows a **clean layered architecture** ensuring scalability, maintainability, and separation of concerns.

---

## 🧱 Project Architecture

```
Cyber_Risk_Assessment-Threat_Intelligence_Platform_using_Python
│
├── backend/                      # FastAPI backend (APIs, DB, business logic)
│   ├── main.py                   # API entry point
│   ├── database.py               # SQLite DB handling
│   └── cratip.db                 # Database file (ignored in Git)
│
├── dashboard/                    # Streamlit dashboard (UI layer)
│   ├── app.py                    # Dashboard entry point
│   ├── data_loader.py            # API data fetcher
│   ├── utils/
│   │   └── pdf_export.py         # PDF report generation
│   └── _pages/                   # Multi-page Streamlit UI
│       ├── home.py
│       ├── nmap.py
│       ├── threat_intel.py
│       ├── risk_analysis.py
│       ├── threat_summary.py
│       ├── vulnerability_insights.py
│       └── ai_analyst.py
│
├── .gitignore                    # Git ignore rules
├── requirements.txt              # Python dependencies
└── README.md                     # Project documentation
```

---

## 🔁 Layered Architecture Explanation

### 🔹 Backend Layer (FastAPI)
- Provides RESTful APIs
- Manages data storage using SQLite
- Handles business logic and computations
- Serves data to the dashboard

### 🔹 Dashboard Layer (Streamlit)
- Interactive user interface
- Visualizes threat and risk data
- Fetches real-time data from backend APIs
- Generates analytical reports

---

## ⚙️ Technologies Used

| Category | Tools |
|-------|------|
| Programming Language | Python 3.9+ |
| Backend Framework | FastAPI |
| Frontend Framework | Streamlit |
| Database | SQLite |
| API Server | Uvicorn |
| Visualization | Plotly |
| Data Handling | Pandas |
| HTTP Client | Requests |
| Version Control | Git & GitHub |

---

## 🚀 Getting Started

### 1️⃣ Clone the Repository

```bash
git clone https://github.com/ksaikiran950/Cyber_Risk_Assessment-Threat_Intelligence_Platform_using_Python.git
cd Cyber_Risk_Assessment-Threat_Intelligence_Platform_using_Python
```

---

### 2️⃣ Create & Activate Virtual Environment

```bash
python -m venv .venv
.venv\Scripts\activate   # Windows
```

---

### 3️⃣ Install Dependencies

```bash
pip install -r requirements.txt
```

---

## ▶️ Running the Application

### 🔹 Start Backend (FastAPI)

```bash
cd backend
uvicorn main:app --reload
```

- Backend URL: http://127.0.0.1:8000
- API Docs (Swagger): http://127.0.0.1:8000/docs

---

### 🔹 Start Dashboard (Streamlit)

Open **a new terminal**:

```bash
cd dashboard
streamlit run app.py
```

- Dashboard URL: http://localhost:8501

---

## 📊 Key Features

- 🔍 Threat intelligence analysis
- ⚠️ Cyber risk assessment & scoring
- 📈 Interactive dashboards and charts
- 📄 PDF report generation
- 🤖 AI-assisted analyst insights (conceptual)
- 🔗 Seamless backend ↔ dashboard integration

---

## 🔐 Security & Best Practices

- Virtual environment excluded from Git
- Database files ignored from version control
- Clean separation between UI and backend
- Modular and scalable design

---

## 📌 Future Enhancements

- Authentication & role-based access
- Integration with real scanning tools (Nmap, OpenVAS)
- Machine learning–based risk prediction
- Docker & cloud deployment
- CI/CD pipeline integration

---

## 📄 License

This project is intended for **academic, educational, and learning purposes**.

---

## 📬 Contact

**K Sai Kiran**  
GitHub: https://github.com/ksaikiran950  
