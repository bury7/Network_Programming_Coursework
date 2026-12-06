# Network_Programming_Coursework

[![CI](https://github.com/bury7/Network_Programming_Coursework/actions/workflows/sample-ci.yml/badge.svg)](https://github.com/bury7/Network_Programming_Coursework/actions/workflows/sample-ci.yml)
[![Docker Hub](https://img.shields.io/docker/image-size/bury7/network-programming-coursework/latest?label=docker%20hub)](https://hub.docker.com/r/bury7/network-programming-coursework)

This is a repository with the coursework I did as part of a network programming course at the university.

The image is published on Docker Hub: [bury7/network-programming-coursework](https://hub.docker.com/r/bury7/network-programming-coursework).

## Task

1. Create a separate repository for the project code.
2. Develop an integrated Python project that meets the following requirements:
   - develop a web server with one of the frameworks, following the tasks of Lab 2. The web server must:
     - handle at least one path;
     - authenticate requests with Basic Auth;
   - integrate the REST API from Lab 3 into the project;
   - cover one of the functions with unit tests written with `pytest`;
   - write CI with GitHub Actions that builds the web project into a container and publishes it on Docker Hub, following the example https://github.com/dandrushko/python-lab.
3. Optional: check that the web application starts from the published container.

## Solution

**Mini-SOC** is a small security operations center. It has three parts.

- **Honeypot sensors** listen on fake SSH, Telnet, FTP, SMTP and HTTP ports and report every connection to the API.
- **A Flask REST API** stores the events and runs detection rules on them. It also scans the hosts you register for open ports, keeps the history and raises alerts.
- **Telegram notifications** deliver every new alert to a chat.

```
 attacker ──TCP──▶ honeypot sensor (socket server, fake banners)
                        │ POST /api/events  (X-Sensor-Key)
                        ▼
 analyst ──Basic Auth──▶ Flask REST API ──▶ SQLite: users, sensors, events, alerts,
                        │   │                       targets, scans, audit log, IP intel
                        │   ├─ detection rules ──▶ alerts ──▶ Telegram Bot API
                        │   └─ port scanner (socket connect + banner grab) ──▶ targets
                        └─ ip-api.com (optional country/ASN of attacker IPs)
```

### How it uses the labs

| Lab                         | Where it is used                                                                                                                                                     |
|-----------------------------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Lab 1: HTTP clients, public APIs, Telegram | `requests` client in the sensor ([honeypot.py](src/minisoc/honeypot.py)), Telegram Bot API alerts ([notify.py](src/minisoc/notify.py)), ip-api.com enrichment ([intel.py](src/minisoc/intel.py)) |
| Lab 2: Flask server         | Flask app factory, query parameters, POST bodies, and JSON/XML/plain text chosen by a header ([stats.py](src/minisoc/stats.py))                                      |
| Lab 3: REST API, Basic Auth, SQLite | `GET`/`POST`/`PUT`/`DELETE` on `/api/targets` and `/api/targets/<id>`, Basic Auth with users and hashed passwords in SQLite ([auth.py](src/minisoc/auth.py), [storage.py](src/minisoc/storage.py)) |
| Lab 4: Socket API           | Multi-port TCP honeypot server with `selectors` and threads ([honeypot.py](src/minisoc/honeypot.py)), TCP connect scanner with banner grabbing ([scanner.py](src/minisoc/scanner.py)) |
| Pz: pytest, pytest-cov      | 97 tests with real sockets, 99% line and branch coverage, the run fails below 90% ([tests/](tests))                                                                  |
| CI: GitHub Actions          | Lint, types, tests, coverage gate, image build, smoke test of the container and push to Docker Hub ([sample-ci.yml](.github/workflows/sample-ci.yml))               |

### Endpoints

Every path except `/health` and `POST /api/events` needs HTTP Basic authentication. Errors come back as JSON, for example `{"error": "Target 42 not found"}`.

| Path                         | Methods                        | Role    | What it does                                                         |
|------------------------------|--------------------------------|---------|----------------------------------------------------------------------|
| `/`                          | `GET`                          | any     | Service name, version and the current user                           |
| `/health`                    | `GET`                          | none    | Health check for Docker                                              |
| `/api/events`                | `POST`                         | sensor  | A sensor reports a connection (`X-Sensor-Key` header)                |
| `/api/events`                | `GET`                          | any     | List events, filters `src_ip`, `dst_port`, `sensor`, `since`, `limit`, `offset` |
| `/api/events/<id>`           | `GET`, `DELETE`                | any / admin | One event, with country and ASN when enrichment is on            |
| `/api/alerts`                | `GET`                          | any     | List alerts, filters `status`, `severity`                            |
| `/api/alerts/<id>`           | `GET`, `PUT`                   | any     | Read an alert, set its status: `open`, `acknowledged`, `closed`      |
| `/api/targets`               | `GET`, `POST`, `DELETE`        | any / admin | List, add or delete all scan targets                             |
| `/api/targets/<id>`          | `GET`, `PUT`, `DELETE`         | any / admin | Read, update or delete one target                                |
| `/api/targets/<id>/scans`    | `GET`, `POST`                  | any     | Scan history of a target, start a new scan (runs in the background) |
| `/api/scans`, `/api/scans/<id>` | `GET`                       | any     | Scans with open ports, banners and the diff against the previous scan |
| `/api/stats`                 | `GET`                          | any     | Summary as JSON, XML or text, chosen by the `Accept` header          |
| `/api/users`, `/api/users/<name>` | `GET`, `POST`, `PUT`, `DELETE` | admin | Manage users and their roles (`admin`, `analyst`)                 |
| `/api/sensors`, `/api/sensors/<name>` | `GET`, `POST`, `DELETE` | admin  | Register sensors (the key is shown once) and revoke them          |
| `/api/audit`                 | `GET`                          | admin   | Audit log of logins that failed and every change                     |

### Detection rules

| Rule                  | Severity | Fires when                                                                 |
|-----------------------|----------|----------------------------------------------------------------------------|
| `honeypot-bruteforce` | high     | One IP connects to the same honeypot port 5 times within 5 minutes         |
| `port-scan`           | medium   | One IP touches 3 different honeypot ports within 5 minutes                 |
| `new-open-port`       | medium   | A scan finds ports that were closed in the previous scan of the target     |
| `api-bruteforce`      | high     | One address fails Basic Auth 5 times within 15 minutes and gets locked out |

The same rule does not fire again for the same source while its alert is still open or acknowledged. Every new alert goes to Telegram when a bot is configured.

### Security decisions

- Passwords are stored as salted hashes (werkzeug scrypt). An unknown user is hashed against a dummy hash, so response time does not reveal which usernames exist.
- After 5 failed logins an address gets `429 Too Many Requests` with `Retry-After` for 15 minutes, and the lockout raises an alert.
- There are two roles: analysts read data, start scans and handle alerts; only admins change targets, users and sensors. The last admin cannot be demoted.
- Sensor keys are random 256-bit tokens. Only their SHA-256 is stored, and the key is shown once when the sensor is created.
- The scanner only scans targets that resolve into the allowed networks (private and loopback by default). It checks again at scan time, in case DNS changed. It scans at most 1024 ports per target.
- The honeypot caps the payload (1 KB), the read time (5 s) and the number of clients at once (64). Clients beyond the limit are dropped.
- Request bodies are limited to 64 KB. All SQL uses parameters. The container runs as a non-root user.

## How to run

### Locally
Install [uv](https://docs.astral.sh/uv/), then from the repository root:

```bash
uv sync
uv run flask --app minisoc add-user admin --role admin
uv run flask --app minisoc add-sensor honeypot-1     # prints the sensor key once
uv run flask --app minisoc run
```

In a second terminal start a sensor with the printed key:

```bash
uv run minisoc-honeypot --key <sensor key> --api-url http://127.0.0.1:5000
```

Try it:

```bash
nc 127.0.0.1 2222                                  # fake SSH banner, the connection becomes an event
curl -u admin:<password> http://127.0.0.1:5000/api/events
curl -u admin:<password> -H "Accept: text/plain" http://127.0.0.1:5000/api/stats
curl -u admin:<password> -H "Content-Type: application/json" \
     --data '{"name": "my laptop", "host": "127.0.0.1", "ports": "22,80,2000-2600,8081"}' \
     http://127.0.0.1:5000/api/targets
curl -u admin:<password> -X POST http://127.0.0.1:5000/api/targets/1/scans
curl -u admin:<password> http://127.0.0.1:5000/api/scans/1
```

### Configuration
Settings come from environment variables with the `MINISOC_` prefix. Numbers and `true`/`false` are parsed.

| Variable                                         | Default                         | Meaning                                         |
|--------------------------------------------------|---------------------------------|-------------------------------------------------|
| `MINISOC_ADMIN_USERNAME`, `MINISOC_ADMIN_PASSWORD` | not set                       | Admin created (or updated) on start             |
| `MINISOC_SENSOR_NAME`, `MINISOC_SENSOR_KEY`      | not set                         | Sensor created (or updated) on start            |
| `MINISOC_TELEGRAM_BOT_TOKEN`, `MINISOC_TELEGRAM_CHAT_ID` | not set                 | Telegram alerts                                 |
| `MINISOC_INTEL_ENABLED`                          | `false`                         | Country and ASN of public attacker IPs          |
| `MINISOC_ALLOWED_SCAN_NETWORKS`                  | private and loopback networks   | Networks the scanner may touch                  |
| `MINISOC_LOGIN_MAX_FAILURES`, `MINISOC_LOGIN_WINDOW_SECONDS` | `5`, `900`          | Basic Auth lockout                              |
| `MINISOC_BRUTEFORCE_HITS`, `MINISOC_PORTSCAN_PORTS`, `MINISOC_DETECTION_WINDOW_SECONDS` | `5`, `3`, `300` | Detection thresholds              |
| `MINISOC_DATABASE`                               | `instance/minisoc.db`           | SQLite file                                     |

The sensor reads `SENSOR_KEY`, `SENSOR_API_URL`, `HONEYPOT_HOST` and `HONEYPOT_LISTEN` (default `2222:ssh,2323:telnet,2121:ftp,2525:smtp,8081:http`).

### Tests
```bash
uv run pytest
```

The tests use real sockets for the honeypot and the scanner, and a temporary SQLite database. The coverage report is printed after the run, and the run fails below 90%. For an HTML report add `--cov-report=html`.

### Docker
One image runs both parts: the API by default and the sensor with the `minisoc-honeypot` command.

```bash
docker build -t minisoc .
docker run -p 5000:5000 -e MINISOC_ADMIN_USERNAME=admin -e MINISOC_ADMIN_PASSWORD=<password> minisoc
```

The whole stack (API and one sensor) runs with Docker Compose:

```bash
cp env.example .env      # then set MINISOC_ADMIN_PASSWORD and SENSOR_KEY
docker compose up --build
```

Data lives in the `minisoc-data` volume.

### CI and Docker Hub
The workflow runs on every pull request, on every push to `main`, and by hand. The `test` job checks formatting, lint and types. It then runs the tests and fails if coverage is below `COVERAGE_MIN` (90%). The coverage table goes to the job summary, and `coverage.xml` and `junit.xml` are uploaded as artifacts.

The `build-and-push` job builds the image and starts it. It checks that `/health` answers, that Basic Auth lets the admin in, and that requests without credentials get `401`. On a push to `main` it then pushes the image to Docker Hub as [`bury7/network-programming-coursework`](https://hub.docker.com/r/bury7/network-programming-coursework), tagged `latest` and with the commit SHA.

One-time setup:

1. On Docker Hub open **Account settings** → **Personal access tokens** → **Generate new token** with **Read & Write** access.
2. In this GitHub repository open **Settings** → **Secrets and variables** → **Actions** and add two repository secrets:
   - `DOCKERHUB_USERNAME`: your Docker Hub username;
   - `DOCKERHUB_TOKEN`: the token from step 1.
3. Push to `main` and watch the run in the **Actions** tab.

### Run the published image
```bash
docker run -p 5000:5000 -e MINISOC_ADMIN_USERNAME=admin -e MINISOC_ADMIN_PASSWORD=<password> bury7/network-programming-coursework
curl -u admin:<password> http://127.0.0.1:5000/
```
