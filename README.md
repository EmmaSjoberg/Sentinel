# Sentinel — Security Log Analyzer

![Python](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)
![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite&logoColor=white)
![JavaScript](https://img.shields.io/badge/JavaScript-ES6+-F7DF1E?logo=javascript&logoColor=black)
![Docker](https://img.shields.io/badge/Docker-Supported-2496ED?logo=docker&logoColor=white)
![Version](https://img.shields.io/badge/Version-2.0-172B4D)

Sentinel is a local security operations dashboard designed to analyze authentication logs, detect suspicious activity and support structured security investigations.

The application combines rule-based threat detection, persistent data storage, investigation management, configurable detection rules and automated PDF incident reporting in a responsive web interface.

Sentinel is an independently developed portfolio project demonstrating software engineering, cybersecurity fundamentals, data analysis and security-oriented application development.

![Sentinel Security Overview](screenshots/overview.png)

## Table of Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Detection Rules](#detection-rules)
- [Getting Started](#getting-started)
- [Architecture](#architecture)
- [Technologies](#technologies)
- [Data Management](#data-management)
- [Incident Reporting](#incident-reporting)
- [Command-Line Interface](#command-line-interface)
- [Testing and Continuous Integration](#testing-and-continuous-integration)
- [Security and Data Privacy](#security-and-data-privacy)
- [Technical Skills Demonstrated](#technical-skills-demonstrated)
- [Limitations](#limitations)

## Features

| Feature            | Description                                                                                                           |
| ------------------ | --------------------------------------------------------------------------------------------------------------------- |
| Security Overview  | Monitor authentication activity, alert severity, activity trends and recent security alerts.                          |
| Alerts             | Search, filter, sort and inspect detected suspicious activity.                                                        |
| Event Explorer     | Explore authentication events by account, IP address, authentication result and source.                               |
| Investigations     | Manage security cases, update investigation statuses, document findings and inspect related events.                   |
| Detection Rules    | Configure detection thresholds, time windows and individual rule activation.                                          |
| Audit Log          | Review recorded changes within the workspace.                                                                         |
| Data Management    | Import synthetic CSV logs, download a CSV template, export data and restore the demonstration environment.            |
| Incident Reporting | Generate downloadable PDF reports containing case information, investigation notes and related authentication events. |

### Sentinel 2.0

Version 2.0 focuses on maintainability, application security, testing and reproducible deployment.

Key improvements include:

- Layered backend architecture with dedicated repositories and services.
- Modular JavaScript frontend using ES modules.
- Enhanced CSV, JSON and application input validation.
- HTTP security headers and request validation.
- Improved API error handling.
- Automated PDF incident reporting.
- Expanded automated test suite.
- Continuous integration using GitHub Actions.
- Docker support with persistent database storage.
- Explicit Python dependency management.

## Screenshots

<details>
<summary><strong>Alerts</strong></summary>

Search, filter and prioritize security alerts based on severity, status and other attributes.

![Alerts](screenshots/alerts.png)

</details>

<details>
<summary><strong>Event Explorer</strong></summary>

Explore authentication logs and filter events by authentication result, source, IP address or account.

![Event Explorer](screenshots/event-explorer.png)

</details>

<details>
<summary><strong>Investigations</strong></summary>

Inspect security cases, review possible false positives, update investigation statuses and document findings.

![Investigations](screenshots/investigations.png)

</details>

<details>
<summary><strong>Detection Rules</strong></summary>

Manage detection thresholds, time windows and individual rule activation.

![Detection Rules](screenshots/detection-rules.png)

</details>

<details>
<summary><strong>Audit Log</strong></summary>

Review recorded workspace activity, including investigation updates, detection rule changes and data imports.

![Audit Log](screenshots/audit-log.png)

</details>

<details>
<summary><strong>Data Management</strong></summary>

Import synthetic authentication logs, export security data and restore the original demonstration environment.

![Data Management](screenshots/data-management.png)

</details>

## Detection Rules

Sentinel uses five rule-based detection mechanisms to identify potentially suspicious authentication activity.

| Detection Rule                  | Default Condition                                                               | Severity |
| ------------------------------- | ------------------------------------------------------------------------------- | -------- |
| Repeated failed logins          | 5 failures from one IP within 5 minutes                                         | High     |
| Password spraying               | 4 distinct failed accounts from one IP within 10 minutes                        | High     |
| Successful login after failures | Successful login after 3 failures for the same account and IP within 10 minutes | Critical |
| Suspicious login hours          | Successful login between 00:00 and 05:00 UTC, excluding 05:00                   | Low      |
| Unusual login volume            | 12 authentication events from one IP within 5 minutes                           | Medium   |

Detection thresholds and time windows can be configured through the dashboard, except for the suspicious login hours rule, which uses a fixed UTC time interval.

All rules can be enabled or disabled individually.

The detection engine uses configurable thresholds, time-based analysis and sliding window techniques to identify suspicious authentication patterns.

### Investigation Workflow

Detected alerts can be reviewed and assigned one of the following investigation statuses:

- New
- Investigating
- Resolved
- False Positive

Each alert includes a description of the detected activity, severity, associated IP address, detection timestamp and possible explanations for false positives.

Investigators can document their findings, inspect related authentication events and download an incident report.

Detection rules are heuristics rather than proof of attacks. Existing alerts are retained when detection rules change.

## Getting Started

Sentinel can be run locally using Python or inside a Docker container.

The application automatically initializes its SQLite database and loads the synthetic demonstration dataset on first startup.

### Clone the Repository

```bash
git clone https://github.com/EmmaSjoberg/Sentinel.git
cd Sentinel
```

### Option 1 — Run Locally with Python

#### Requirements

- Python 3.13 recommended
- pip
- A modern web browser

#### Windows (PowerShell)

Create a virtual environment:

```powershell
py -m venv .venv
```

Install dependencies:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Start the application:

```powershell
.\.venv\Scripts\python.exe dashboard.py
```

#### macOS or Linux

Create a virtual environment:

```bash
python3 -m venv .venv
```

Install dependencies:

```bash
.venv/bin/python -m pip install -r requirements.txt
```

Start the application:

```bash
.venv/bin/python dashboard.py
```

Open your browser and enter the following address in the address bar:

```text
http://localhost:8000
```

Press `Ctrl+C` in the terminal to stop the server.

### Option 2 — Run with Docker

#### Requirements

- Docker Desktop or Docker Engine
- A modern web browser

Build the Docker image from the project directory:

```bash
docker build -t sentinel:2.0 .
```

Start the container:

```bash
docker run --name sentinel -p 127.0.0.1:8000:8000 -v sentinel-data:/app/runtime sentinel:2.0
```

Open your browser and enter:

```text
http://localhost:8000
```

The Docker configuration:

- Uses a lightweight Python base image.
- Installs the required Python dependencies.
- Runs the application as a non-root user.
- Publishes the application on the local loopback interface.
- Stores the SQLite database in a persistent Docker volume.

#### Container Management

Stop the container:

```bash
docker stop sentinel
```

Restart an existing container:

```bash
docker start sentinel
```

Remove the container:

```bash
docker rm sentinel
```

The database is retained in the `sentinel-data` Docker volume when the container is removed.

Do not run the local Python server and Docker container on port 8000 at the same time.

## Architecture

Sentinel uses a layered backend architecture and a modular frontend to separate application responsibilities and improve maintainability.

```mermaid
flowchart TD
    A["Web Dashboard<br/>HTML, CSS and JavaScript"]
    B["HTTP / JSON API"]
    C["Store / Application Facade"]
    D["Service Layer"]
    E["Repository Layer"]
    F[("SQLite Database")]
    G["Detection Engine"]
    H["Input Validation"]
    I["PDF Report Service"]

    A <-->|HTTP requests| B
    B --> C
    C --> D
    D --> E
    E --> F
    D --> G
    D --> H
    C --> I
```

### Backend

The backend separates HTTP request handling, application coordination, business logic, detection algorithms, validation and database operations.

| Component          | Responsibility                                                                        |
| ------------------ | ------------------------------------------------------------------------------------- |
| HTTP Server        | API endpoints, static file delivery, request validation and HTTP security headers.    |
| Application Facade | Coordinates repositories, services and database transactions.                         |
| Service Layer      | Business logic for events, alerts, detection rules, dashboard data and PDF reporting. |
| Repository Layer   | Encapsulates database queries and persistence operations.                             |
| Detection Engine   | Evaluates authentication events against configurable detection rules.                 |
| Validation         | Validates imported data, timestamps, IP addresses and text fields.                    |
| Database           | Defines the SQLite schema and manages database connections.                           |

### Frontend

The frontend uses native JavaScript ES modules to separate application state, API communication, reusable components, filtering, pagination and page-specific functionality.

This structure reduces coupling between interface components and improves code readability without introducing an external frontend framework.

### Project Structure

```text
Sentinel/
├── .github/
│   └── workflows/
│       └── ci.yml
├── data/
│   └── sample_logins.csv
├── screenshots/
├── security_analyzer/
│   ├── repositories/
│   │   ├── alert_repository.py
│   │   ├── audit_repository.py
│   │   ├── event_repository.py
│   │   └── rule_repository.py
│   ├── services/
│   │   ├── alert_service.py
│   │   ├── dashboard_service.py
│   │   ├── event_service.py
│   │   ├── report_service.py
│   │   └── rule_service.py
│   ├── __init__.py
│   ├── __main__.py
│   ├── analyzer.py
│   ├── config.py
│   ├── database.py
│   ├── detection.py
│   ├── platform.py
│   └── validation.py
├── tests/
├── web/
│   ├── js/
│   │   └── pages/
│   ├── app.js
│   ├── favicon.svg
│   ├── index.html
│   └── style.css
├── .dockerignore
├── .gitignore
├── dashboard.py
├── Dockerfile
├── generate_demo.py
├── requirements.txt
└── README.md
```

The directory structure above highlights the main application components. Some supporting modules and package initialization files are omitted for readability.

### API

The frontend communicates with the backend through a lightweight HTTP and JSON API implemented using Python's standard library.

| Method | Endpoint                  | Purpose                                      |
| ------ | ------------------------- | -------------------------------------------- |
| GET    | `/api/report`             | Retrieve dashboard and workspace data.       |
| POST   | `/api/import`             | Import authentication events.                |
| POST   | `/api/alert`              | Update investigation status and notes.       |
| POST   | `/api/rule`               | Update detection rule settings.              |
| POST   | `/api/reset`              | Restore the demonstration environment.       |
| GET    | `/api/incidents/{id}/pdf` | Generate and download a PDF incident report. |

## Technologies

| Technology            | Purpose                                                          |
| --------------------- | ---------------------------------------------------------------- |
| Python                | Backend development, application logic and detection algorithms. |
| SQLite                | Persistent relational data storage.                              |
| HTML5                 | Semantic interface structure.                                    |
| CSS3                  | Styling and responsive interface design.                         |
| JavaScript ES Modules | Frontend architecture, interaction and API communication.        |
| HTTP / JSON           | Communication between the frontend and backend.                  |
| ReportLab             | PDF incident report generation.                                  |
| unittest              | Automated unit and integration testing.                          |
| unittest.mock         | Isolation testing and dependency mocking.                        |
| GitHub Actions        | Continuous integration and automated test execution.             |
| Docker                | Containerized application execution.                             |
| Git                   | Version control and development workflow.                        |

The application uses Python's standard library for HTTP communication, database operations, data processing and testing.

ReportLab is the external runtime dependency used for PDF generation. Dependencies are managed through `requirements.txt`.

## Data Management

Sentinel includes a reproducible synthetic authentication dataset containing 2,723 events.

The dataset demonstrates normal authentication activity alongside patterns designed to trigger the detection rules.

### CSV Import

Additional synthetic authentication logs can be imported using the following format:

```csv
timestamp,ip_address,username,status,source
2026-11-28T10:00:00,192.0.2.10,demo_user,SUCCESS,web
2026-11-28T10:01:00,192.0.2.10,demo_user,FAILURE,web
```

| Field      | Description                                       |
| ---------- | ------------------------------------------------- |
| timestamp  | ISO 8601 authentication timestamp.                |
| ip_address | Valid IPv4 or IPv6 address.                       |
| username   | Account associated with the authentication event. |
| status     | Authentication result: SUCCESS or FAILURE.        |
| source     | Application or authentication source.             |

### Import Validation

Imported data is validated before being stored.

Validation includes:

- Required CSV columns.
- Duplicate and empty column names.
- Invalid CSV syntax and inconsistent row structures.
- Valid IPv4 and IPv6 addresses.
- Supported authentication statuses.
- Timestamp normalization.
- Maximum field lengths.
- Invalid control characters.
- Maximum CSV size of 1 MB.
- Maximum of 10,000 events per import.

Duplicate authentication events are ignored.

Timestamps containing timezone information are normalized to UTC. Timestamps without timezone information are treated as UTC.

### Data Export

The application supports:

- CSV export of authentication events.
- CSV export of security alerts.
- CSV export of audit entries.
- JSON export of authentication events, alerts and audit entries.
- Complete workspace export in JSON format.
- PDF incident reports.

The original demonstration environment can be restored through Data Management.

Resetting the environment removes local modifications and audit history.

## Incident Reporting

Sentinel supports downloadable PDF reports for individual security cases.

Reports are generated on the backend using ReportLab and reflect the saved investigation information.

Each report includes:

- Unique case identifier.
- Detection rule and severity.
- Associated IP address.
- Detection timestamp in UTC.
- Current investigation status.
- Detection details.
- False positive considerations.
- Saved investigation notes.
- Up to 10 recent related authentication events.
- Report generation timestamp.
- Context and limitations of the reported findings.

Reports can be downloaded directly from the alert or investigation details view.

Related authentication events represent recent activity from the same IP address and are not necessarily the exact events that triggered the alert.

PDF reports are generated on demand and are intended for demonstration and educational investigation workflows.

## Command-Line Interface

Sentinel also includes a command-line interface for analyzing repeated failed logins without starting the web dashboard.

With the virtual environment activated, run the default analysis:

```bash
python -m security_analyzer
```

Configure the detection threshold and time window:

```bash
python -m security_analyzer --threshold 4 --window 10
```

Export an analysis report:

```bash
python -m security_analyzer --output report.json
```

View available arguments:

```bash
python -m security_analyzer --help
```

The command-line interface focuses on repeated failed logins. All five detection rules are available through the web dashboard.

## Testing and Continuous Integration

Sentinel includes an extensive automated test suite covering detection algorithms, application services, database operations, input validation and HTTP API behavior.

### Test Coverage Areas

| Area                | Examples                                                                   |
| ------------------- | -------------------------------------------------------------------------- |
| Detection Logic     | Detection thresholds, time windows and suspicious authentication patterns. |
| Input Validation    | Invalid timestamps, IP addresses, CSV structures and unsupported values.   |
| Boundary Testing    | Maximum field lengths, import limits and detection rule boundaries.        |
| Database Operations | Persistence, duplicate prevention and demo environment restoration.        |
| Service Layer       | Investigation updates, rule configuration and dependency isolation.        |
| HTTP API            | Endpoint behavior, request validation and response status codes.           |
| Security Controls   | Host and Origin validation, security headers and restricted file access.   |
| Error Handling      | Invalid requests and prevention of internal error disclosure.              |
| PDF Endpoint        | Report download responses, content types and invalid incident identifiers. |

The test suite combines unit testing, integration testing, negative testing, boundary value analysis and regression testing.

Service tests use mocked dependencies, database tests use temporary SQLite databases, and HTTP tests communicate with a temporary local server.

### Run Automated Tests

Run the tests from the project directory after installing the dependencies.

Windows (PowerShell):

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

macOS or Linux:

```bash
.venv/bin/python -m unittest discover -s tests -v
```

With an activated virtual environment:

```bash
python -m unittest discover -s tests -v
```

### Continuous Integration

GitHub Actions is configured to run the automated test suite on:

- Pushes to the main branch.
- Pull requests targeting the main branch.
- Manual workflow execution.

The CI workflow uses an Ubuntu environment with Python 3.13, installs the required dependencies and executes the complete automated test suite.

Workflow configuration:

```text
.github/workflows/ci.yml
```

This provides automated feedback on code changes and helps identify regressions during development.

## Security and Data Privacy

Sentinel is designed as a security-oriented educational application for local use with synthetic data.

Security controls are implemented across the frontend, HTTP API, application services and database layer.

### Implemented Security Controls

| Security Area          | Implementation                                                                         |
| ---------------------- | -------------------------------------------------------------------------------------- |
| Network Exposure       | Localhost binding by default and loopback-only Docker port publishing.                 |
| SQL Injection          | Parameterized SQL queries.                                                             |
| Input Validation       | Validation of CSV data, JSON payloads, investigation notes and rule settings.          |
| Cross-Site Requests    | Host, Origin and Fetch Metadata validation.                                            |
| Cross-Site Scripting   | HTML escaping and Content Security Policy.                                             |
| Clickjacking           | X-Frame-Options and CSP frame restrictions.                                            |
| Content Sniffing       | X-Content-Type-Options security header.                                                |
| File Access            | Explicit allowlist of publicly accessible static files.                                |
| Resource Limits        | HTTP request size, CSV import size, row limits and field length restrictions.          |
| JSON Validation        | Rejection of malformed JSON, duplicate object keys and unsupported payload structures. |
| Error Disclosure       | Generic responses for unexpected internal server errors.                               |
| CSV Injection          | Formula injection protection when exporting CSV data.                                  |
| Container Security     | Application execution as a non-root user.                                              |
| Destructive Operations | Explicit confirmation before restoring the demonstration environment.                  |

The local SQLite database and generated analysis report are excluded from version control.

These controls demonstrate defensive programming and security-oriented development practices. They do not constitute a comprehensive security audit or guarantee protection against all threats.

## Technical Skills Demonstrated

### Software Engineering

- Layered application architecture.
- Repository and service patterns.
- Separation of concerns.
- Modular frontend development.
- HTTP and JSON API design.
- Database persistence and transaction management.
- Refactoring and maintainability.

### Cybersecurity

- Authentication log analysis.
- Rule-based threat detection.
- Password spraying and suspicious login pattern identification.
- Security alert prioritization.
- Investigation workflows.
- False positive considerations.
- Secure input validation.
- HTTP security controls.
- Incident reporting and audit logging.

### Software Quality

- Unit and integration testing.
- Dependency mocking and isolation testing.
- Boundary value analysis.
- Negative and regression testing.
- API and security control testing.
- Continuous integration.

### Development and Deployment

- Git-based version control.
- Feature branch development.
- Python dependency management.
- Docker containerization.
- Persistent container storage.
- Technical documentation.

## Limitations

Sentinel is an educational security operations demonstration and is not intended for production deployment.

Current limitations include:

- No real-time monitoring or live log collection.
- No user authentication or role-based access control.
- No tamper-proof audit logging.
- No integration with external security platforms.
- Detection rules may produce false positives or miss suspicious activity.
- Alert severity is rule-based rather than a calibrated risk probability.
- Demonstration case statuses are illustrative.
- Related events are contextual rather than verified evidence of an attack.
- Resetting the demo removes local changes and audit history.

The application should remain accessible only from the local machine and should not be used to process real authentication logs or sensitive information.

---

Developed independently as a software engineering and cybersecurity portfolio project.
