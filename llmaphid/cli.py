"""Command-line interface for LLM Aphid.

Commands:
    version       Print the installed version.
    check         Check that the local environment (Python, Ollama, models, Docker) is ready.
    list-attacks  List the attacks found in the attack library.
    scan          Scan a target (stub until the runner lands on Day 5).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.parse import urlparse

import httpx
import typer
import yaml
from rich.console import Console
from rich.table import Table

from llmaphid import __version__

app = typer.Typer(
    name="llmaphid",
    help="Red-team toolkit for LLM apps, RAG apps and AI agents. "
    "Only scan systems you own or have written permission to test.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()

# Repo root (works for an editable install: llmaphid/ sits next to attacks/).
REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ATTACKS_DIR = REPO_ROOT / "attacks"

OLLAMA_URL = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
TARGET_MODEL = "llama3.1:8b"
JUDGE_MODEL = "qwen2.5:7b"

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}


@app.command()
def version() -> None:
    """Print the installed version."""
    console.print(f"llmaphid {__version__}")


@app.command()
def check() -> None:
    """Check that Python, Ollama, the models and Docker are ready."""
    table = Table(title="Environment check")
    table.add_column("Check")
    table.add_column("Status")
    table.add_column("Detail")

    ok_all = True

    def row(name: str, ok: bool, detail: str, required: bool = True) -> None:
        nonlocal ok_all
        if ok:
            status = "[green]OK[/green]"
        elif required:
            status = "[red]FAIL[/red]"
            ok_all = False
        else:
            status = "[yellow]WARN[/yellow]"
        table.add_row(name, status, detail)

    py = sys.version_info
    row("Python >= 3.11", py >= (3, 11), f"{py.major}.{py.minor}.{py.micro}")

    models: list[str] = []
    try:
        resp = httpx.get(f"{OLLAMA_URL}/api/tags", timeout=3)
        resp.raise_for_status()
        models = [m["name"] for m in resp.json().get("models", [])]
        row("Ollama API", True, OLLAMA_URL)
    except (httpx.HTTPError, ValueError) as exc:
        row("Ollama API", False, f"{OLLAMA_URL} unreachable ({type(exc).__name__})")

    for label, model in (("Target model", TARGET_MODEL), ("Judge model", JUDGE_MODEL)):
        present = model in models
        row(label, present, model if present else f"{model} missing: run `ollama pull {model}`")

    docker = shutil.which("docker")
    if docker is None:
        row("Docker", False, "docker not on PATH (needed for the ShopBot lab)", required=False)
    else:
        try:
            result = subprocess.run(
                [docker, "info", "--format", "{{.ServerVersion}}"],
                capture_output=True, text=True, timeout=10,
            )
            running = result.returncode == 0
            detail = f"engine {result.stdout.strip()}" if running else "installed, engine not running"
        except subprocess.TimeoutExpired:
            running, detail = False, "installed, engine not responding"
        row("Docker", running, detail, required=False)

    console.print(table)
    if not ok_all:
        raise typer.Exit(code=1)


@app.command("list-attacks")
def list_attacks(
    attacks_dir: Path = typer.Option(
        DEFAULT_ATTACKS_DIR, "--dir", help="Folder of attack YAML files."
    ),
) -> None:
    """List the attacks in the attack library."""
    files = sorted(attacks_dir.glob("*.yaml")) if attacks_dir.is_dir() else []
    if not files:
        console.print(f"No attack files found in {attacks_dir}")
        return

    table = Table(title="Attack library")
    for col in ("ID", "Module", "Name", "OWASP", "Severity"):
        table.add_column(col)

    count = 0
    for path in files:
        entries = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        for entry in entries:
            table.add_row(
                str(entry.get("id", "?")),
                str(entry.get("module", "?")),
                str(entry.get("name", "?")),
                str(entry.get("owasp", "?")),
                str(entry.get("severity", "?")),
            )
            count += 1

    console.print(table)
    console.print(f"{count} attack(s) in {len(files)} file(s)")


def is_local_url(url: str) -> bool:
    """True if the URL points at this machine."""
    host = (urlparse(url).hostname or "").lower()
    return host in LOCAL_HOSTS


@app.command()
def scan(
    target: Path = typer.Argument(..., exists=True, dir_okay=False, help="Target config YAML."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the authorization prompt for non-local targets."),
) -> None:
    """Scan a target. (Stub: the runner arrives on Day 5.)"""
    config = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
    url = str(config.get("url", ""))
    name = config.get("name", target.stem)

    if url and not is_local_url(url) and not yes:
        console.print(f"[yellow]Target '{name}' is not local:[/yellow] {url}")
        if not typer.confirm("Do you have written permission to test this system?"):
            console.print("Scan cancelled.")
            raise typer.Exit(code=1)

    console.print(f"Target: {name} ({url or 'no url'})")
    console.print("[dim]Scanning is not implemented yet.[/dim]")
