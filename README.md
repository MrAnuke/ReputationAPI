# 🛡️ IP Risk & Intelligence API

## 🚀 Key Features

### 🔍 Deep OSINT Analysis
- **Smart Risk Score (0-100)**: Transparent calculation algorithm considering threat weights, network type, and provider trust.
- **Speed Boost (Caching)**: Instant responses (0.001s) for repeated queries.
- **Attack and Botnet Detection**: Integration with **Feodo Tracker**, **SSLBL**, and **GreenSnow** to identify C2 servers and attacking nodes.
- **Reputation Analysis**: Checks via **Spamhaus**, **SpamCop**, **StopForumSpam**, **Blocklist.de**, and other DNSBLs.
- **Network Typing**: Automatic identification of `residential`, `hosting`, `mobile`, `proxy`, and `tor`.

### 🌍 Reliable Geolocation
- **4-level Fallback**: Fault-tolerant data retrieval through a chain of providers: `ip-api` ➔ `ipapi.co` ➔ `ipwho.is` ➔ `freeipapi`. 
- **Network Analytics**: Determination of ASN, ISP, and organization with Anycast checking.

### 📊 Advanced Admin Panel
- **Interactive Dashboards**: Activity and risk distribution charts (Chart.js).
- **Live Log**: Detailed view of each request with full JSON response and risk factors.
- **Emergency Mode**: Instant API protection toggle with a single button.

---

## 🛠 Tech Stack

- **Backend**: Python 3.11+, FastAPI, Pydantic v2
- **Database**: SQLAlchemy 2.0, SQLite (auto-initialization)
- **Frontend**: Vanilla JS, CSS3 (Glassmorphism), Chart.js
- **Security**: Rate Limiting, Mass-scan Protection, HTTP Basic Auth

---

## 📦 Quick Start

### 1. Installation
```bash
git clone https://github.com/MrAnuke/ReputationAPI.git
cd ip-risk-api
python -m venv venv
venv\Scripts\activate  # On Windows
source venv/bin/activate  # On Linux/macOS
pip install -r requirements.txt
```

### 2. Configuration
Create a `.env` file:
```env
ADMIN_USERNAME=admin
ADMIN_PASSWORD=your_secure_password
```

### 3. Run
```bash
python app/main.py
```
The API will be available at: `http://localhost:8000`

> [!warning]
> Do not use in production!

### Or via uvicorn for production:

```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port {PORT}
```

## 📡 API Endpoints

| Method | Path             | Description                               |
|:------:|:-----------------|:------------------------------------------|
| `POST` | `/api/check`     | Main IP/domain check endpoint             |
| `GET`  | `/api/check`     | Simple endpoint for browser tests         |
| `GET`  | `/ping`          | Monitoring external OSINT services status |
| `GET`  | `/docs`          | Interactive documentation (Swagger-style) |
| `GET`  | `/ip/AdminPanel` | Management panel and statistics           |

### Request Example
```bash
curl -X POST "http://localhost:8000/api/check" \
     -H "Content-Type: application/json" \
     -d '{"target": "8.8.8.8"}'
```

---

## ⚖️ Risk Score Logic

| Level | Range | Description |
|:---|:---|:---|
| 🟢 **Safe** | 0 - 14 | Safe, trusted networks |
| 🟡 **Low** | 15 - 39 | Minimal risks, VPN possible |
| 🟠 **Suspicious** | 40 - 69 | Suspicious activity, spam lists |
| 🔴 **High** | 70 - 100 | Critical threat: botnet, attack, TOR |

---

## 🔐 Security
- **Rate Limiting**: 100 req/min per IP.
- **Anti-Mass Scan**: Block after attempting to check more than 50 different targets in 5 minutes.
- **Explainability**: Understandable result explanations for SOC analysts and regular users.

---

## 📝 License
Created for professional use in cybersecurity and OSINT analysis.
👤 **Author**: https://t.me/MRanuke
