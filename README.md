# Network Programming Coursework. Network application and continuous integration

[![CI](https://github.com/bury7/Network_Programming_Coursework/actions/workflows/sample-ci.yml/badge.svg)](https://github.com/bury7/Network_Programming_Coursework/actions/workflows/sample-ci.yml)
[![Docker Hub](https://img.shields.io/badge/docker%20hub-bury7%2Fnetwork--programming--coursework-blue?logo=docker)](https://hub.docker.com/r/bury7/network-programming-coursework)

Mini-SOC: honeypot sensors, a Flask REST API with Basic Auth, detection rules, a port scanner and Telegram alerts, tested and published to Docker Hub by GitHub Actions.

## Goal

Bring the skills from the labs together in one network application, cover it with tests, and set up continuous integration that builds the application into a container and publishes it.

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

**Mini-SOC** is a small security operations center. It has three parts:

- **Honeypot sensors** listen on fake SSH, Telnet, FTP, SMTP and HTTP ports and report every connection to the API.
- **A Flask REST API** stores the events and runs detection rules on them. It also scans the hosts you register for open ports, keeps the scan history and raises alerts.
- **Telegram notifications** deliver every new alert to a chat.

```
 attacker ──TCP──▶ honeypot sensor (socket server, fake banners)
                        │ POST /api/events  (X-Sensor-Key)
                        ▼
 analyst ──Basic Auth──▶ Flask REST API ──▶ SQLite: users, sensors, events, alerts,
                        │   │                       targets, scans, audit log, IP intel
                        │   ├─ detection rules ──▶ alerts ──▶ Telegram Bot API (background)
                        │   └─ scan queue ──▶ port scanner (TCP connect + banner) ──▶ targets
                        └─ ip-api.com (optional country and ASN of attacker IPs)
```

### How the task is covered

| Requirement                         | Where it is done                                                                                                                                                                                  |
|-------------------------------------|---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
| Web server on a framework (Lab 2)   | Flask app factory with blueprints ([\_\_init\_\_.py](src/minisoc/__init__.py)), query parameters, JSON bodies, and JSON/XML/text chosen by the `Accept` header ([stats.py](src/minisoc/stats.py)) |
| Basic Auth                          | Every path except `/health` and `POST /api/events`; users with hashed passwords and roles, lockout after failed logins ([auth.py](src/minisoc/auth.py))                                          |
| REST API from Lab 3                 | `GET`/`POST`/`PUT`/`DELETE` on `/api/targets` and `/api/targets/<id>` ([targets.py](src/minisoc/targets.py)), stored in SQLite ([storage/](src/minisoc/storage))                                  |
| HTTP clients and Telegram (Lab 1)   | `requests` client in the sensor ([honeypot.py](src/minisoc/honeypot.py)), Telegram Bot API ([notify.py](src/minisoc/notify.py)), ip-api.com enrichment ([intel.py](src/minisoc/intel.py))        |
| Socket API (Lab 4)                  | Multi-port TCP honeypot with `selectors` and threads ([honeypot.py](src/minisoc/honeypot.py)), TCP connect scanner with banner grabbing ([scanner.py](src/minisoc/scanner.py))                   |
| Unit tests with `pytest`            | 126 tests with real sockets and a temporary database, over 99% line and branch coverage; the run fails below 90% ([tests/](tests))                                                               |
| CI: container to Docker Hub         | Lint, types, tests, image build, smoke test of the container and push to Docker Hub ([sample-ci.yml](.github/workflows/sample-ci.yml))                                                           |
| Optional: run the published image   | The CI smoke test starts the built container before it is pushed; see [Run the published image](#run-the-published-image)                                                                        |

### Detection rules

| Rule                  | Severity | Fires when                                                                 |
|-----------------------|----------|----------------------------------------------------------------------------|
| `honeypot-bruteforce` | high     | One IP connects to the same honeypot port 5 times within 5 minutes         |
| `port-scan`           | medium   | One IP touches 3 different honeypot ports within 5 minutes                 |
| `new-open-port`       | medium   | A scan finds ports that were closed in the previous scan of the target     |
| `api-bruteforce`      | high     | One address fails Basic Auth 5 times within 15 minutes and gets locked out |

The same rule does not fire again for the same source while its alert is still open or acknowledged.

### Security decisions

- Passwords are stored as salted hashes (werkzeug scrypt). An unknown user is checked against a dummy hash, so the response time does not reveal which usernames exist.
- Two roles: analysts read data, start scans and handle alerts; only admins change targets, users and sensors. The last admin cannot be demoted, and an admin cannot delete their own account.
- Sensor keys are random 256-bit tokens. Only their SHA-256 is stored, and the key is shown once.
- The scanner only scans hosts that resolve into the allowed networks (private and loopback by default), checks again at scan time in case DNS changed, and scans at most 1024 ports per target.
- The honeypot caps the payload (1 KB), the read time and the number of clients at once (64).
- Request bodies are limited to 64 KB, all SQL uses parameters, every change goes to the audit log, and the container runs as a non-root user.

## Project structure

```
.
├── .github/workflows/sample-ci.yml   # CI: checks, tests, image build, smoke test, push
├── src/minisoc/
│   ├── __init__.py      # create_app: config, blueprints, Basic Auth, error handlers
│   ├── config.py        # Settings loaded from MINISOC_* variables
│   ├── services.py      # Components and Services containers
│   ├── auth.py          # Basic Auth, roles, lockout, audit
│   ├── core.py          # / and /health
│   ├── events.py        # events from sensors
│   ├── alerts.py        # alerts and their triage status
│   ├── targets.py       # targets, the REST resource from Lab 3
│   ├── scans.py         # scan history
│   ├── stats.py         # summary as JSON, XML or text
│   ├── admin.py         # users, sensors, audit log
│   ├── detection.py     # detection rules and AlertService
│   ├── runner.py        # ScanRunner (background queue) and ScanDiff
│   ├── scanner.py       # PortScanner
│   ├── intel.py         # IpIntel (ip-api.com, cached)
│   ├── notify.py        # Telegram notifier, sent in the background
│   ├── honeypot.py      # the sensor and the minisoc-honeypot command
│   ├── cli.py           # add-user and add-sensor commands
│   ├── validation.py    # input validation, mapped to 400
│   ├── web.py           # JSON and query helpers
│   └── storage/         # schema, models and stores on SQLite
├── tests/               # pytest suite
├── postman/             # Postman collection for the REST API
├── Dockerfile           # two-stage image, gunicorn
├── compose.yaml         # API and one sensor
├── env.example          # variables for Docker Compose
└── pyproject.toml       # dependencies, ruff, ty, pytest and coverage settings
```

## Endpoints

Every path except `/health` and `POST /api/events` needs HTTP Basic authentication. Errors come back as JSON, for example `{"error": "Target 42 not found"}`.

| Path                                  | Methods                        | Role          | What it does                                                                     |
|---------------------------------------|--------------------------------|---------------|----------------------------------------------------------------------------------|
| `/`                                   | `GET`                          | any           | Service name, version and the current user                                       |
| `/health`                             | `GET`                          | none          | Health check for Docker                                                          |
| `/api/events`                         | `POST`                         | sensor        | A sensor reports a connection (`X-Sensor-Key` header)                            |
| `/api/events`                         | `GET`                          | any           | List events, filters `src_ip`, `dst_port`, `sensor`, `since`, `limit`, `offset`  |
| `/api/events/<id>`                    | `GET`, `DELETE`                | any / admin   | One event, with country and ASN when enrichment is on                            |
| `/api/alerts`                         | `GET`                          | any           | List alerts, filters `status`, `severity`                                        |
| `/api/alerts/<id>`                    | `GET`, `PUT`                   | any           | Read an alert, set its status: `open`, `acknowledged`, `closed`                  |
| `/api/targets`                        | `GET`, `POST`, `DELETE`        | any / admin   | List, add or delete all scan targets                                             |
| `/api/targets/<id>`                   | `GET`, `PUT`, `DELETE`         | any / admin   | Read, update or delete one target                                                |
| `/api/targets/<id>/scans`             | `GET`, `POST`                  | any           | Scan history of a target, start a new scan in the background                     |
| `/api/scans`, `/api/scans/<id>`       | `GET`                          | any           | Scans with open ports, banners and the diff against the previous scan            |
| `/api/stats`                          | `GET`                          | any           | Summary as JSON, XML or text, chosen by the `Accept` header                      |
| `/api/users`, `/api/users/<name>`     | `GET`, `POST`, `PUT`, `DELETE` | admin         | Manage users and their roles (`admin`, `analyst`)                                |
| `/api/sensors`, `/api/sensors/<name>` | `GET`, `POST`, `DELETE`        | admin         | Register sensors (the key is shown once) and revoke them                         |
| `/api/audit`                          | `GET`                          | admin         | Audit log of failed logins and every change                                      |

"any / admin" means any user can read, and only an admin can change.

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
curl -u admin:password http://127.0.0.1:5000/api/events
curl -u admin:password -H "Accept: text/plain" http://127.0.0.1:5000/api/stats
curl -u admin:password -H "Content-Type: application/json" \
     --data '{"name": "my laptop", "host": "127.0.0.1", "ports": "22,80,2000-2600,8081"}' \
     http://127.0.0.1:5000/api/targets
curl -u admin:password -X POST http://127.0.0.1:5000/api/targets/1/scans
curl -u admin:password http://127.0.0.1:5000/api/scans/1
```

### Postman

Import `postman/minisoc.postman_collection.json` into Postman. The collection uses Basic Auth with the
`username` and `password` collection variables (`admin` / `password`) and sends requests to `baseUrl`
(`http://127.0.0.1:5000`); change them in the collection's Variables tab if needed. Run the whole
collection with the Collection Runner: it checks `/health`, a request without credentials (401), a wrong
password (401), then creates, reads, updates and deletes a target, starts a scan, gets the stats as JSON, XML
and text, checks that an analyst can read but not change targets (403), lists events and alerts,
acknowledges the first open alert (skipped when there is none) and reads the audit log. Every request has tests for its status code and body.

### Configuration

Settings come from environment variables named `MINISOC_` plus the setting name. Booleans accept `1`/`true`/`yes`/`on` and `0`/`false`/`no`/`off`. An invalid value stops the start and names the variable.

| Variable                                                     | Default                       | Meaning                                         |
|--------------------------------------------------------------|-------------------------------|-------------------------------------------------|
| `MINISOC_DATABASE`                                           | `instance/minisoc.db`         | SQLite file                                     |
| `MINISOC_ADMIN_USERNAME`, `MINISOC_ADMIN_PASSWORD`           | not set                       | Admin created (or updated) on start             |
| `MINISOC_SENSOR_NAME`, `MINISOC_SENSOR_KEY`                  | not set                       | Sensor created (or updated) on start            |
| `MINISOC_TELEGRAM_BOT_TOKEN`, `MINISOC_TELEGRAM_CHAT_ID`     | not set                       | Telegram alerts                                 |
| `MINISOC_INTEL_ENABLED`                                      | `false`                       | Country and ASN of public attacker IPs          |
| `MINISOC_ALLOWED_SCAN_NETWORKS`                              | private and loopback networks | Networks the scanner may touch                  |
| `MINISOC_SCAN_TIMEOUT`, `MINISOC_SCAN_SYNC`                  | `0.5`, `false`                | Connect timeout per port; run scans inline      |
| `MINISOC_SCAN_WORKERS`, `MINISOC_SCAN_QUEUE_SIZE`            | `2`, `20`                     | Background scan threads and queue length        |
| `MINISOC_LOGIN_MAX_FAILURES`, `MINISOC_LOGIN_WINDOW_SECONDS` | `5`, `900`                    | Basic Auth lockout                              |
| `MINISOC_BRUTEFORCE_HITS`, `MINISOC_PORTSCAN_PORTS`, `MINISOC_DETECTION_WINDOW_SECONDS` | `5`, `3`, `300` | Detection thresholds                  |

The sensor reads `SENSOR_API_URL` (default `http://127.0.0.1:5000`), `SENSOR_KEY`, `HONEYPOT_HOST` (default `0.0.0.0`) and `HONEYPOT_LISTEN` (default `2222:ssh,2323:telnet,2121:ftp,2525:smtp,8081:http`).

### Telegram alerts

The running instance sends its alerts through [@minisoc_alerts_bot](https://t.me/minisoc_alerts_bot); the Lab 1 bot [@network_labs_bot](https://t.me/network_labs_bot) works too. To use your own bot:

1. Create it with [@BotFather](https://t.me/BotFather) (`/newbot`) and keep the token it sends.
2. Open the bot and press **Start**: a bot can only write to chats that wrote to it first.
3. Open `https://api.telegram.org/bot<token>/getUpdates` and take `chat.id` from the `/start` message.
4. Start the API with both variables set:

```bash
read -rs "MINISOC_TELEGRAM_BOT_TOKEN?Token: " && export MINISOC_TELEGRAM_BOT_TOKEN   # zsh; in bash: read -rsp "Token: " ...
export MINISOC_TELEGRAM_CHAT_ID=<chat id>
uv run flask --app minisoc run
```

Every new alert then arrives as a message such as:

```
🔴 Mini-SOC alert #1 [high]
Rule: honeypot-bruteforce
Source: 127.0.0.1
5 connections to ssh port 2222 within 5 min
```

`flask run` does not read the `.env` file; Docker Compose does, so for the containers put both variables there.

### Tests and checks

```bash
uv run ruff format --check .
uv run ruff check .
uv run ty check
uv run pytest
```

The coverage report is printed after the run, and the run fails below 90% (`fail_under` in [pyproject.toml](pyproject.toml)).

### Docker

One image runs both parts: the API by default (gunicorn, `WEB_CONCURRENCY` workers, 2 by default) and the sensor with the `minisoc-honeypot` command.

```bash
docker build -t minisoc .
docker run -p 5000:5000 -e MINISOC_ADMIN_USERNAME=admin -e MINISOC_ADMIN_PASSWORD=password minisoc
```

The whole stack (API and one sensor) runs with Docker Compose:

```bash
cp env.example .env      # then set MINISOC_ADMIN_PASSWORD and SENSOR_KEY
docker compose up --build
```

Data lives in the `minisoc-data` volume.

### Run the published image

```bash
docker run -p 5000:5000 -e MINISOC_ADMIN_USERNAME=admin -e MINISOC_ADMIN_PASSWORD=password \
    bury7/network-programming-coursework
curl -u admin:password http://127.0.0.1:5000/
```

## CI pipeline

[sample-ci.yml](.github/workflows/sample-ci.yml) runs on every pull request, every push to `main` and by hand. A newer push to the same branch cancels the run still in progress, and every job has a timeout.

1. **Checks, tests & coverage**: `uv sync --locked`, `ruff format --check`, `ruff check`, `ty check`, then `pytest` with the 90% coverage gate. The coverage table goes to the job summary, and `coverage.xml` and `junit.xml` are uploaded as the `test-reports` artifact.
2. **Build, smoke test & push image** (only after the first job passes): builds the image once and starts it. It waits for `/health`, checks that the admin gets in with Basic Auth and that a request without credentials gets `401`. On a push to `main` it pushes that same tested image to Docker Hub as [`bury7/network-programming-coursework`](https://hub.docker.com/r/bury7/network-programming-coursework), tagged `latest` and with the commit SHA.

One-time setup:

1. On Docker Hub open **Account settings** → **Personal access tokens** → **Generate new token** with **Read & Write** access.
2. In this GitHub repository open **Settings** → **Secrets and variables** → **Actions** and add two repository secrets:
   - `DOCKERHUB_USERNAME`: the Docker Hub username;
   - `DOCKERHUB_TOKEN`: the token from step 1.
3. Push to `main` and watch the run in the **Actions** tab.

## Behaviour notes

- A lockout lasts its full window; a successful login during the window does not clear it.
- `PUT /api/users/<name>` keeps the role when it is left out; an empty body returns `400`.
- `POST /api/sensors` with an existing name returns `409`. To rotate a key, use `flask --app minisoc add-sensor` with the same name.
- When the scan queue is full, starting a scan returns `503` and the scan is saved as failed.
- Scans left running when the API stopped are marked failed on the next start.
- Reopening an alert returns `409` when another open alert of the same rule and source already exists.
- Telegram messages are sent in the background, so a slow or failing Telegram API does not slow down requests.
- Docker Compose publishes the API on `127.0.0.1:5000` only; put a TLS reverse proxy in front to expose it.

## Conclusions

The coursework joins the labs into one application: socket servers and clients, an HTTP client, a Flask REST API with Basic Auth and SQLite storage, and a Telegram integration. The `pytest` suite exercises it with real sockets and keeps coverage above 90%. The GitHub Actions pipeline lints, type checks and tests every change, builds the container once, checks that it starts and answers, and publishes that tested image to Docker Hub, so the published image is known to run.
