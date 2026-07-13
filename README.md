# 🔒 Login Anomaly Detection System

A production-ready AI-powered login anomaly detection system that combines machine learning with rule-based security checks to identify suspicious login attempts in real-time.

## 🌟 Features

### Authentication
- **User Registration**: Secure account creation with email validation
- **JWT Authentication**: Token-based authentication with configurable expiration
- **Password Hashing**: Bcrypt-based secure password storage

### Login Monitoring
- **Comprehensive Logging**: Captures timestamp, IP, browser, OS, device ID, country, city, and geolocation
- **Feature Extraction**: Automatically generates security features including:
  - Failed login count
  - Login hour patterns
  - Login frequency
  - New device detection
  - Impossible travel detection
  - Unusual country detection
  - Unusual IP detection

### Machine Learning
- **Isolation Forest**: Unsupervised anomaly detection algorithm
- **Real-time Scoring**: Generates anomaly scores (0-1 scale)
- **Risk Classification**: Categorizes logins as Normal, Suspicious, or High Risk
- **Model Persistence**: Save and load trained models

### Rule Engine
- **Impossible Travel Detection**: Identifies logins that would require superhuman travel speeds
- **New Device Detection**: Flags logins from previously unseen devices
- **Brute Force Detection**: Identifies repeated failed login attempts
- **Multiple Failed Logins**: Tracks patterns of failed authentication
- **Different Country Detection**: Flags logins from unusual geographic locations

### Admin Dashboard (Streamlit)
- **Real-time Monitoring**: View recent login attempts
- **Risk Score Visualization**: Interactive charts and graphs
- **Anomaly Timeline**: Track anomaly scores over time
- **Top IPs/Countries**: Identify frequent sources
- **ML Statistics**: View model performance metrics
- **Rule Flag Analysis**: See which security rules are triggered

## 🛠 Tech Stack

- **Backend**: FastAPI, Uvicorn
- **Database**: SQLite with SQLAlchemy ORM
- **Authentication**: JWT with python-jose
- **Machine Learning**: Scikit-Learn (Isolation Forest)
- **Data Processing**: Pandas, NumPy
- **Dashboard**: Streamlit with Plotly
- **Containerization**: Docker, Docker Compose

## 📁 Project Structure

```
login-anomaly-detection/
├── app/
│   ├── core/
│   │   ├── __init__.py
│   │   └── config.py          # Application configuration
│   ├── database/
│   │   ├── __init__.py
│   │   └── base.py            # Database session management
│   ├── models/
│   │   ├── __init__.py
│   │   ├── user.py            # User model
│   │   ├── login_log.py       # Login log model
│   │   └── device.py          # Device model
│   ├── routers/
│   │   ├── __init__.py
│   │   ├── schemas.py         # Pydantic schemas
│   │   ├── auth.py            # Authentication endpoints
│   │   ├── login_logs.py      # Login log endpoints
│   │   └── prediction.py      # Prediction endpoints
│   ├── services/
│   │   ├── __init__.py
│   │   ├── login_monitor.py   # Login monitoring service
│   │   └── rule_engine.py     # Rule-based security checks
│   ├── utils/
│   │   ├── __init__.py
│   │   └── security.py        # Security utilities (JWT, hashing)
│   ├── ml/
│   │   ├── __init__.py
│   │   └── anomaly_detector.py # ML anomaly detection
│   ├── __init__.py
│   └── main.py                # FastAPI application
├── tests/
├── docs/
├── dashboard.py               # Streamlit dashboard
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

## 🚀 Quick Start

### Prerequisites

- Python 3.11 or higher
- pip
- Docker (optional, for containerized deployment)

### Local Development

1. **Clone the repository**
```bash
git clone <repository-url>
cd login-anomaly-detection
```

2. **Create virtual environment**
```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

4. **Configure environment**
```bash
cp .env.example .env
# Edit .env with your configuration
```

5. **Run the API server**
```bash
uvicorn app.main:app --reload --host 0.0.0.0 --port 8000
```

6. **Run the dashboard** (in a new terminal)
```bash
streamlit run dashboard.py
```

7. **Access the application**
- API: http://localhost:8000
- API Documentation: http://localhost:8000/docs
- Dashboard: http://localhost:8501

### Docker Deployment

1. **Build and run with Docker Compose**
```bash
docker-compose up --build
```

2. **Access the application**
- API: http://localhost:8000
- Dashboard: http://localhost:8501

## 📡 API Endpoints

### Authentication

#### Register User
```http
POST /auth/register
Content-Type: application/json

{
  "email": "user@example.com",
  "username": "johndoe",
  "password": "securepassword123"
}
```

#### Login
```http
POST /auth/login
Content-Type: application/json

{
  "email": "user@example.com",
  "password": "securepassword123"
}
```

#### Get Current User
```http
GET /auth/me
Authorization: Bearer <token>
```

### Login Logs

#### Create Login Log
```http
POST /logs/
Authorization: Bearer <token>
Content-Type: application/json

{
  "user_id": 1,
  "ip_address": "192.168.1.1",
  "user_agent": "Mozilla/5.0...",
  "country": "US",
  "city": "San Francisco",
  "latitude": 37.7749,
  "longitude": -122.4194,
  "success": true
}
```

#### Get Login Logs
```http
GET /logs/?skip=0&limit=100&risk_level=high_risk
Authorization: Bearer <token>
```

#### Get Login Statistics
```http
GET /logs/stats
Authorization: Bearer <token>
```

### Prediction

#### Predict Anomaly
```http
POST /predict/
Authorization: Bearer <token>
Content-Type: application/json

{
  "user_id": 1,
  "ip_address": "192.168.1.1",
  "user_agent": "Mozilla/5.0...",
  "country": "US",
  "latitude": 37.7749,
  "longitude": -122.4194
}
```

#### Get Model Info
```http
GET /predict/model-info
Authorization: Bearer <token>
```

## 🔧 Configuration

Edit `.env` file to customize the application:

```env
# Application
APP_NAME=Login Anomaly Detection System
APP_VERSION=1.0.0
DEBUG=True

# Security
SECRET_KEY=your-secret-key-change-in-production
ALGORITHM=HS256
ACCESS_TOKEN_EXPIRE_MINUTES=30

# Database
DATABASE_URL=sqlite:///./login_anomaly.db

# ML Settings
ISOLATION_FOREST_CONTAMINATION=0.1
ISOLATION_FOREST_N_ESTIMATORS=100
ANOMALY_THRESHOLD=0.5

# Rule Engine
MAX_FAILED_ATTEMPTS=5
IMPOSSIBLE_TRAVEL_THRESHOLD_KMH=1000
BRUTE_FORCE_WINDOW_MINUTES=15
```

## 🌐 Deployment

### Render Backend

1. **Prepare for deployment**
```bash
# Ensure .env is configured for production
# Set DEBUG=False
# Use a strong SECRET_KEY
```

2. **Deploy to Render**
- Create a new Web Service on Render
- Connect your GitHub repository
- Set environment variables in Render dashboard
- Build command: `pip install -r requirements.txt`
- Start command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`

### Streamlit Frontend

1. **Deploy to Streamlit Cloud**
- Create a `requirements.txt` (already included)
- Create a `.streamlit/config.toml`:
```toml
[server]
port = 8501
enableCORS = false
enableXsrfProtection = false

[theme]
primaryColor = "#FF4B4B"
backgroundColor = "#FFFFFF"
```

- Push to GitHub
- Connect repository to Streamlit Cloud
- Set `API_URL` environment variable to your deployed API URL

## 🧪 Testing

Run tests with pytest:
```bash
pytest tests/
```

## 📊 Dashboard Features

The Streamlit dashboard provides:

- **Authentication**: Secure login with JWT tokens
- **Statistics Cards**: Total logins, success rate, risk distribution
- **Risk Level Pie Chart**: Visual breakdown of normal/suspicious/high-risk logins
- **Success Rate Gauge**: Overall authentication success percentage
- **Recent Login Table**: Filterable table of recent login attempts
- **Anomaly Timeline**: Scatter plot of anomaly scores over time
- **Top IPs/Countries**: Bar charts of most frequent sources
- **ML Statistics**: Average and maximum anomaly scores
- **Rule Flags**: Visualization of triggered security rules

## 🔒 Security Features

- **Password Hashing**: Bcrypt with salt
- **JWT Tokens**: Secure token-based authentication
- **CORS Protection**: Configurable origin whitelist
- **Rate Limiting**: Built-in brute force detection
- **Geolocation Analysis**: Country and city-based anomaly detection
- **Device Fingerprinting**: Track known devices per user
- **Impossible Travel**: Detect physically impossible login sequences

## 🤝 Contributing

Contributions are welcome! Please follow these steps:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Write tests for new features
5. Submit a pull request

## 📝 License

This project is licensed under the MIT License.

## 👨‍💻 Author

Built as a portfolio project demonstrating:
- Full-stack Python development
- Machine learning integration
- Security best practices
- Production-ready code quality
- Docker containerization
- Real-time data visualization

## 🙏 Acknowledgments

- FastAPI for the excellent web framework
- Scikit-Learn for ML tools
- Streamlit for the dashboard framework
- The open-source community

---

**Note**: This is a demonstration project. For production use, additional security measures such as rate limiting, input validation, and monitoring should be implemented.
