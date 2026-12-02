"""Allow `python -m llmaphid` (useful when Windows blocks the pip-generated llmaphid.exe)."""

from llmaphid.cli import app

app(prog_name="llmaphid")
