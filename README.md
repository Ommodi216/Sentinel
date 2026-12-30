# SENTINEL SIEM
### AI-Powered Security Information and Event Management Platform

SENTINEL is an AI-powered Security Information and Event Management (SIEM) platform designed to detect, analyze, monitor, and investigate potential cybersecurity threats using Machine Learning, Deep Learning, Graph Neural Networks, and Large Language Models.

The platform combines traditional security monitoring with intelligent threat detection to help security analysts identify suspicious activities, analyze security events, and investigate potential threats through a centralized dashboard.

---

## 🚀 Project Overview

SENTINEL SIEM provides a centralized security monitoring environment that integrates log management, threat detection, anomaly detection, AI-powered security analysis, and alert management.

It uses multiple machine learning models and intelligent analysis techniques to identify suspicious patterns and support security investigations.

The platform is developed using Spring Boot for the backend, Python for AI/ML services, and a web-based dashboard for security monitoring.

## ✨ Key Features

- **Real-Time Security Monitoring:** Centralized monitoring of security events and system logs.
- **Intelligent Threat Detection:** Detects suspicious activities using machine learning algorithms.
- **Machine Learning Integration:** Integrates XGBoost, LightGBM, and Isolation Forest models.
- **Deep Learning:** Uses Autoencoder-based anomaly detection.
- **Graph Neural Networks (GNN):** Models relationships between users, IP addresses, hosts, processes, and security alerts.
- **AI-Powered Security Analysis:** Integrates Large Language Models (LLMs) to generate security explanations based on available evidence.
- **Alert Management:** Search, filter, investigate, and resolve security alerts.
- **User Authentication:** Provides role-based access for ADMIN, ANALYST, and VIEWER users.
- **Audit Logging:** Maintains records of important user activities and security-related actions.
- **Dashboard Analytics:** Displays security statistics and monitoring information.

## 🧠 AI & Machine Learning Models

SENTINEL integrates multiple AI/ML techniques for intelligent security analysis.

| Model | Purpose |
|---|---|
| XGBoost | Machine learning-based threat classification |
| LightGBM | Efficient threat classification |
| Isolation Forest | Anomaly detection |
| Autoencoder | Deep learning-based anomaly detection |
| Graph Neural Network | Relationship-based security analysis |
| LLM | Evidence-based security explanations and investigation support |

### LLM Integration

The platform integrates Large Language Models through Ollama to support security analysis.

The LLM analysis component is designed to generate explanations using available security evidence and detection results rather than independently declaring unverified security incidents.

## 🏗️ Technology Stack

**Backend**
- Java
- Spring Boot
- Spring Security
- REST APIs
- Maven

**AI & Machine Learning**
- Python
- FastAPI
- Scikit-learn
- XGBoost
- LightGBM
- PyTorch
- Graph Neural Networks
- Ollama
- Large Language Models

**Frontend**
- HTML5
- CSS3
- JavaScript

**Database**
- PostgreSQL

**Development Tools**
- IntelliJ IDEA
- Git
- GitHub
- Visual Studio Code
- VMware Workstation

## 📂 Project Structure

```text
SENTINEL/
│
├── ai-service/
│   ├── dataset/
│   ├── models/
│   │   ├── autoencoder/
│   │   ├── gnn/
│   │   ├── isolation_forest/
│   │   ├── lightgbm/
│   │   └── xgboost/
│   │
│   ├── schemas/
│   ├── services/
│   │   └── llm/
│   ├── app.py
│   └── requirements.txt
│
├── src/
│   ├── main/
│   │   ├── java/
│   │   │   └── com/siem/mini_siem/
│   │   │       ├── ai/
│   │   │       ├── config/
│   │   │       ├── controller/
│   │   │       ├── detector/
│   │   │       ├── dto/
│   │   │       ├── entity/
│   │   │       ├── repository/
│   │   │       ├── service/
│   │   │       └── specification/
│   │   │
│   │   └── resources/
│   │       ├── static/
│   │       ├── templates/
│   │       └── application.properties
│   │
│   └── test/
│
├── .gitignore
├── pom.xml
├── mvnw
├── mvnw.cmd
└── README.md
```

## ⚙️ Installation & Setup

### Prerequisites

Make sure the following tools are installed:

- Java JDK
- Python 3.11
- Maven (or use the included Maven Wrapper)
- PostgreSQL
- Ollama (for local LLM integration)
- Git

### 1. Clone the Repository

```bash
git clone https://github.com/Ommodi216/Sentinel.git
```

Navigate to the project directory:

```bash
cd Sentinel
```

### 2. Configure the Database

Create a PostgreSQL database and configure the database connection in:

```text
src/main/resources/application.properties
```

Configure database credentials using environment variables. Do not commit passwords or other sensitive credentials to GitHub.

### 3. Set Up the Python AI Service

Navigate to the AI service directory:

```bash
cd ai-service
```

Create a virtual environment:

```bash
python -m venv venv
```

Activate it on Windows:

```powershell
.\venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Start the AI service:

```bash
uvicorn app:app --host 0.0.0.0 --port 8000
```

### 4. Start the Spring Boot Application

Open another terminal in the project root directory.

Run:

```bash
.\mvnw.cmd spring-boot:run
```

The Spring Boot application runs using its configured server port.

### 5. Configure Ollama

Install and start Ollama, then pull the required model if it is not already available:

```bash
ollama pull qwen2.5:1.5b
```

Make sure the LLM service configuration matches your local Ollama setup.

## 🔍 Security Monitoring Capabilities

SENTINEL includes security detection components for identifying activities such as:

- Brute Force Attempts
- Unauthorized Access
- Port Scanning
- Suspicious IP Activity
- Abnormal Behaviour Patterns

Detected events can be analyzed and managed through the centralized alert management system.

## 👥 User Roles

| Role | Access |
|---|---|
| ADMIN | Administrative operations, user management, security monitoring |
| ANALYST | Security monitoring, alert investigation, and alert resolution |
| VIEWER | Read-only access to monitoring information |

## 🎯 Project Objectives

1. Develop an intelligent security monitoring platform.
2. Integrate machine learning and deep learning for threat detection.
3. Identify abnormal security patterns using anomaly detection.
4. Analyze relationships between security entities using graph-based learning.
5. Provide evidence-based AI explanations for security investigations.
6. Implement centralized alert management and audit logging.

## 🔮 Future Enhancements

- Advanced threat intelligence integration.
- Enhanced real-time log ingestion.
- Improved model training and evaluation.
- Advanced security visualization.
- Automated incident response workflows.
- Expanded graph-based threat investigation.

## 👨‍💻 Developer

**Om Prakash Modi**

B.Tech – Computer Science and Engineering

Project: SENTINEL SIEM – AI-Powered Security Information and Event Management Platform

GitHub: [Ommodi216](https://github.com/Ommodi216)

---

## 📜 License

This project is developed for academic and educational purposes. Licensing and usage permissions can be defined as the project evolves.

---

**SENTINEL SIEM – Intelligent Security Monitoring Through AI.**
