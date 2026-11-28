# Sentinel — Security Log Analyzer

Sentinel is a local security operations dashboard designed to analyze synthetic authentication logs, detect suspicious activity and support security investigations.

The project demonstrates rule-based detection, data analysis, database persistence, input validation, automated testing and responsive interface design.

Sentinel is an independently developed educational portfolio project, not a production security system.

![Sentinel Security Overview](screenshots/overview.png)

## Features

- **Overview:** Monitor authentication activity, alert severity and recent security alerts.
- **Alerts:** Search, filter, sort and inspect detected suspicious activity.
- **Event Explorer:** Explore authentication events by result, source and other event attributes.
- **Investigations:** Manage security cases, update statuses, record notes and inspect related events.
- **Detection Rules:** Configure detection thresholds and time windows where applicable, or enable and disable rules.
- **Audit Log:** Review recorded changes within the workspace.
- **Data Management:** Import synthetic CSV logs, download a CSV template, export data and reset the demo environment.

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

## Technical Skills Demonstrated

- Python application development
- Rule-based security detection
- Sliding window algorithms
- Data processing and analysis
- SQLite database management
- HTTP and JSON API development
- Input validation and error handling
- Unit and integration testing
- Responsive web development

## Technologies

| Technology   | Purpose                                 |
| ------------ | --------------------------------------- |
| Python 3.10+ | Backend and detection logic             |
| SQLite       | Persistent data storage                 |
| HTML5        | Interface structure                     |
| CSS3         | Styling and responsive design           |
| JavaScript   | Dynamic interface and API communication |
| unittest     | Automated testing                       |

The application uses the Python standard library and requires no third-party runtime packages.

## Getting Started

### Requirements

- Python 3.10 or later
- A modern web browser

### Start the Application

Open a terminal in the project directory.

Windows:

```powershell
py dashboard.py
```

macOS or Linux:

```bash
python3 dashboard.py
```

Open the following address in your browser:

http://127.0.0.1:8000/

The SQLite database is initialized automatically on the first startup.

Press `Ctrl+C` to stop the server.

## Detection Rules

Sentinel uses five rule-based detection mechanisms to identify potentially suspicious authentication activity.

| Rule                            | Default condition                                                      | Severity |
| ------------------------------- | ---------------------------------------------------------------------- | -------- |
| Repeated failed logins          | 5 failures from one IP within 5 minutes                                | High     |
| Password spraying               | 4 distinct failed accounts from one IP within 10 minutes               | High     |
| Successful login after failures | Success after 3 failures for the same account and IP within 10 minutes | Critical |
| Suspicious login hours          | Successful login from 00:00 up to, but not including, 05:00 UTC        | Low      |
| Unusual login volume            | 12 authentication events from one IP within 5 minutes                  | Medium   |

Detection thresholds and time windows can be configured through the dashboard, except for the suspicious login hours rule, which uses a fixed UTC time interval. All rules can be enabled or disabled individually.

Detection rules are heuristics rather than proof of attacks. Each alert includes a description of the detected activity and possible explanations for false positives.

Existing alerts are retained when detection rules change. Related events represent recent activity from the same IP address, not necessarily the exact events that triggered the alert.

## Data Management

Sentinel includes a reproducible synthetic authentication dataset containing 2,723 events.

Additional synthetic authentication logs can be imported using the following CSV format:

```csv
timestamp,ip_address,username,status,source
2026-11-28T10:00:00,192.0.2.10,demo_user,SUCCESS,web
2026-11-28T10:01:00,192.0.2.10,demo_user,FAILURE,web
```

Supported authentication statuses:

- `SUCCESS`
- `FAILURE`

Imported data is validated before being stored. Duplicate authentication events are ignored.

Timestamps with timezone information are normalized to UTC. Timestamps without timezone information are treated as UTC.

Alerts, authentication events and audit entries can be exported as CSV or JSON. A complete workspace export is available in JSON format.

The original demonstration environment can be restored through Data Management.

## Command-Line Interface

Sentinel also includes a command-line interface for analyzing repeated failed logins without starting the web dashboard.

Run the default analysis:

```powershell
py -m security_analyzer
```

Configure the detection threshold and time window:

```powershell
py -m security_analyzer --threshold 4 --window 10
```

Export an analysis report:

```powershell
py -m security_analyzer --output report.json
```

View available arguments:

```powershell
py -m security_analyzer --help
```

The command-line interface focuses on repeated failed logins. All five detection rules are available through the web dashboard.

## Project Structure

```text
Sentinel/
├── data/
│   └── sample_logins.csv
├── screenshots/
│   ├── alerts.png
│   ├── audit-log.png
│   ├── data-management.png
│   ├── detection-rules.png
│   ├── event-explorer.png
│   ├── investigations.png
│   └── overview.png
├── security_analyzer/
│   ├── __init__.py
│   ├── __main__.py
│   ├── analyzer.py
│   └── platform.py
├── tests/
│   ├── test_analyzer.py
│   └── test_platform.py
├── web/
│   ├── app.js
│   ├── favicon.svg
│   ├── index.html
│   └── style.css
├── .gitignore
├── dashboard.py
├── generate_demo.py
└── README.md
```

| Component          | Responsibility                                      |
| ------------------ | --------------------------------------------------- |
| `dashboard.py`     | Local HTTP server and API endpoints                 |
| `analyzer.py`      | Event models, failed login detection and statistics |
| `platform.py`      | Detection rules, validation and database operations |
| `__main__.py`      | Command-line interface                              |
| `generate_demo.py` | Reproducible synthetic dataset generation           |
| `web/`             | Responsive dashboard interface                      |
| `tests/`           | Automated unit and integration tests                |
| `screenshots/`     | Application screenshots                             |

## Testing

The project includes 33 automated tests covering:

- Detection logic
- Boundary values and time windows
- CSV parsing and input validation
- Duplicate event handling
- UTC normalization
- Database persistence
- Investigation management
- Detection rule configuration
- Audit logging
- Demo environment restoration

Run all tests from the project directory:

```powershell
py -m unittest discover -s tests -v
```

On macOS or Linux:

```bash
python3 -m unittest discover -s tests -v
```

Database tests use temporary SQLite databases to avoid modifying the application's local data.

## Security and Data Privacy

Sentinel is intended exclusively for synthetic data.

The project includes:

- Localhost-only server binding
- Parameterized SQL queries
- CSV input validation
- Request size restrictions
- Duplicate event prevention
- CSV formula injection protection
- Confirmation before resetting local data

The local SQLite database and generated `report.json` file are excluded from version control.

## Limitations

Sentinel is an educational security operations demonstration and is not intended for production deployment.

- No real-time monitoring or live log collection.
- No authentication or role-based access control.
- No tamper-proof audit logging.
- Detection rules may produce false positives.
- Alert severity is rule-based rather than a calibrated risk probability.
- Demonstration case statuses are illustrative.
- Resetting the demo removes local changes and audit history.

The application should remain bound to localhost and should not be used to process real authentication logs.
