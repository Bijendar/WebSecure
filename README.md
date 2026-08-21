# WebSecure

WebSecure is a fully functional, asynchronous vulnerability scanner built with Python and Flask. It is designed to audit web applications by crawling their endpoints and automatically detecting common security flaws.

## Features

- **Automated Web Crawler**: Maps out the application structure, identifying forms, links, and endpoints.
- **Vulnerability Scanning**:
  - **SQL Injection (SQLi)**: Detects potential database injection points.
  - **Cross-Site Scripting (XSS)**: Identifies reflected and stored XSS vulnerabilities.
  - **Cross-Site Request Forgery (CSRF)**: Checks for missing CSRF tokens in forms.
  - **Security Headers**: Analyzes HTTP responses for missing security headers (e.g., HSTS, CSP).
  - **Sensitive Data Exposure**: Scans pages for leaked emails, API keys, and sensitive patterns.
- **Reporting**: Generates comprehensive PDF, HTML, and JSON reports detailing findings and severity levels.
- **Web Dashboard**: An intuitive UI to launch scans, monitor progress in real-time, and view historical analytics.

## Prerequisites

- Python 3.8+
- pip (Python package manager)

## Installation

1. **Clone the repository** (or download the source code):
   ```bash
   git clone <your-repository-url>
   cd websecure
   ```

2. **Create a virtual environment** (recommended):
   ```bash
   python3 -m venv venv
   source venv/bin/activate  # On Windows, use `venv\Scripts\activate`
   ```

3. **Install the dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

## Usage

### Running the Web Server

To start the WebSecure dashboard, run:

```bash
python run.py
```

By default, the application will be accessible at `http://localhost:5000`. From the dashboard, you can enter a target URL, select the modules you want to run, and initiate a background scan.

### Running with Docker

WebSecure includes a `Dockerfile` and `docker-compose.yml` for easy containerization.

```bash
docker-compose up -d
```
The application will be exposed on port `5000`.

## Testing

WebSecure includes a comprehensive test suite to ensure the reliability of the scanner and crawler engines.

To run the tests:

```bash
pytest tests/
```

## Disclaimer

**Educational and Authorized Use Only**: WebSecure is intended for educational purposes and for testing web applications you own or have explicit authorization to test. Do not use this tool against targets without prior consent. The developers are not responsible for any misuse of this software.
