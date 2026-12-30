
# Authentication Failure and Lockout Analyzer

### Project Details

- **Name:** Anish Kumar
- **Branch:** Electronics and Communication Engineering (ECE)
- **Roll Number:** 2500320310019
- **Admission Number:** 2025B03110200

## About the Project

Authentication Failure and Lockout Analyzer is a Python-based
security monitoring dashboard.

It analyzes Windows-style security events and identifies
suspicious login activities such as brute-force attacks
and possible password spraying.

It also investigates account lockouts and provides
security recommendations.

## Features

- Failed login analysis
- Brute-force detection
- Password spraying detection
- Successful login after repeated failures
- Account lockout investigation
- Interactive event timeline
- Failed login charts
- CSV file upload
- Adjustable detection threshold
- Security recommendations

## Technologies Used

- Python
- Streamlit
- Pandas
- Plotly

## Windows Security Event IDs

| Event ID | Description |
|---|---|
| 4624 | Successful logon |
| 4625 | Failed logon |
| 4740 | Account locked out |
| 4767 | Account unlocked |

## Project Structure

```text
authentication_failure_lockout_analyzer/
│
├── app.py
├── requirements.txt
├── README.md
├── sample_logs.csv
└── .gitignore
```

## Installation

Install Python 3.10 or newer.

Install the required libraries:

```bash
pip install -r requirements.txt
```

## Run the Project

```bash
streamlit run app.py
```

The dashboard will open in your browser.

## CSV Format

The uploaded CSV file must contain:

- time
- event_id
- user
- ip

## Future Scope

- Machine learning-based anomaly detection
- Real-time security log monitoring
- IP geolocation analysis
- Integration with Wazuh or ELK Stack
- Advanced attack detection

## Disclaimer

This project uses synthetic sample logs for educational
purposes. Detection findings are indicators and do not
prove that an attack has occurred.

---

**Developed by Anish Kumar**
ECE Department
