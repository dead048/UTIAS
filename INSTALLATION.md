# UTIAS installation guide

Use this guide to run a private demo on your computer. You can sign in and try the sample investigations without vendor keys. Use synthetic data only.

## Before you start

1. Extract the entire ZIP. On Windows, right-click it and select **Extract All**.
2. Open the extracted folder containing `INSTALLATION.md`, `start.sh`, `backend` and `frontend`. The GitHub download usually calls this folder `UTIAS-main`. The `legacy` folder contains the previous application.
3. Open a terminal in this folder. On Windows, click File Explorer's address bar, type `powershell` and press Enter. On Linux, right-click inside the folder and choose **Open in Terminal**.
4. Choose **one** installation method below. The first run needs internet access to download dependencies. Stop if a command reports an error.

| Method | Install first |
| --- | --- |
| [Windows PowerShell](#windows-powershell) | [Python 3.12](https://www.python.org/downloads/windows/) with the Python launcher and [Node.js](https://nodejs.org/en/download) 22.12 or newer with npm |
| [Linux or WSL2](#linux-or-wsl2) | Python 3.12 with venv and Node.js 22.12 or newer with npm |
| [Docker on Windows or Linux](#docker-on-windows-or-linux) | Python 3 for configuration and [Docker](https://docs.docker.com/get-started/get-docker/) with Compose v2 |

## Windows PowerShell

Check both runtimes in a newly opened PowerShell window.

```powershell
py -3.12 --version
node --version
npm.cmd --version
```

Create the local configuration and install the Python packages.

```powershell
py -3.12 scripts\configure.py
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Build the frontend. Return to the project folder before starting the server.

```powershell
Push-Location frontend
npm.cmd ci
npm.cmd run build
Pop-Location
```

**Start or restart** from the project folder using this command.

```powershell
.\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 3000 --no-access-log
```

Leave the terminal open. Use Ctrl+C to stop. Continue to [first sign-in](#first-sign-in).

## Linux or WSL2

On Ubuntu 24.04, install Python and venv if needed.

```sh
sudo apt update
sudo apt install -y python3 python3-venv python3-pip
```

Install [Node.js](https://nodejs.org/en/download) 22.12 or newer with npm. For WSL2, install both runtimes inside the Linux distribution. Verify the versions.

```sh
python3 --version
node --version
npm --version
```

**First start** uses the included script to create the environment, install dependencies, build the frontend and start the server. Run it as your regular user.

```sh
sh start.sh
```

Leave the terminal open. Use Ctrl+C to stop. For **later starts** with the same source and installed dependencies, run the following from the project folder.

```sh
.venv/bin/python -m uvicorn backend.main:app --host 127.0.0.1 --port 3000 --no-access-log
```

Continue to [first sign-in](#first-sign-in).

## Docker on Windows or Linux

Start Docker Desktop with Linux containers on Windows or Docker Engine on Linux. Check that `docker compose version` works. Docker builds the frontend inside its container.

On **Windows**, run in PowerShell.

```powershell
py -3.12 scripts\configure.py
docker compose up -d --build --wait
```

On **Linux**, run in the project folder.

```sh
sh start.sh --docker
```

Check all six services with `docker compose ps`. The stack runs the frontend, backend, PostgreSQL, Redis, worker and scheduler. Use `docker compose stop` to stop it and `docker compose up -d --wait` to start it again. Docker stores records in a separate PostgreSQL volume. The native installation uses SQLite. Switching methods does not transfer records.

## First sign-in

1. Wait for startup to finish. The first launch creates the database tables and demo records automatically.
2. Open [http://127.0.0.1:3000](http://127.0.0.1:3000) and sign in with the demo administrator email `admin@utias.local` and password `ChangeMe123!`.
3. Check the Overview dashboard. Search for `192.0.2.42` in IOC Intelligence and open the sample record.
4. Check [System Health](http://127.0.0.1:3000/system-health) for the worker and scheduler. The [readiness endpoint](http://127.0.0.1:3000/health/ready) should return `{"status":"ok"}`.

See [README.md](README.md) for other demo roles and a full investigation walkthrough.

## Troubleshooting

| Symptom | What to do |
| --- | --- |
| Windows cannot find py or npm | Install the listed runtimes, reopen PowerShell and check the versions. Use npm.cmd if PowerShell blocks npm.ps1. |
| A file or module cannot be found | Return to the directory containing start.sh. Use the virtual environment's Python executable shown above. |
| Linux reports that ensurepip is unavailable | Install the venv package matching your Python version and run the setup script again. |
| The browser cannot connect | Check the terminal for a startup error. For Docker, run `docker compose logs --tail 60 backend frontend worker scheduler`. |
| Port 3000 is already in use | For a native installation use the start command with `--port 3001`. For Docker set `WEB_PORT=3001` in .env and repeat `docker compose up -d --wait`. Open http://127.0.0.1:3001. |
| The page is blank after a source update | Run the frontend build steps again or rerun the Linux setup script. For Docker, repeat the build command. |

Keep the generated `.env` private and preserve it between starts. The setup script leaves an existing configuration intact. Keep the demo on your own computer. For a live installation use a fresh directory, separate database and HTTPS. Review [Operations](docs/OPERATIONS.md), [Security](docs/SECURITY.md) and the [release checklist](docs/RELEASE_CHECKLIST.md) before connecting real data.
