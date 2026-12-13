"""Configure the local broker without passing a token on the command line."""

import getpass
import re
import subprocess
from pathlib import Path


def main():
    path = Path(".env")
    if not path.is_file():
        raise SystemExit("Run setup_lab.py first.")
    value = getpass.getpass("OpenRouter API key (hidden, Enter cancels): ").strip()
    if not value:
        return
    if not re.fullmatch(r"[A-Za-z0-9_.-]{20,256}", value):
        raise SystemExit("Invalid key format. Configuration unchanged.")
    lines = path.read_text().splitlines()
    lines = [s for s in lines if not s.startswith("OPENROUTER_API_KEY=")]
    lines.append("OPENROUTER_API_KEY=" + value)
    path.write_text("\n".join(lines) + "\n")
    subprocess.run(
        ["docker", "compose", "up", "-d", "--no-deps", "--force-recreate", "router"],
        check=True,
    )
    print("Open a fixture alert and choose Summarize fixture.")


if __name__ == "__main__":
    main()
