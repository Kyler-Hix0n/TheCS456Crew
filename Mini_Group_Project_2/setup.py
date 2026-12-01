import os
import sys
import subprocess
from pathlib import Path

# Locate the project directory
project_directory = Path(__file__).resolve().parent

# Locate the virtual environment
venv_directory = project_directory / ".venv"

# Determine the Python executable based on the OS
if os.name == "nt":
    python_path = venv_directory / "Scripts" / "python.exe"
else:
    python_path = venv_directory / "bin" / "python"

# Create the virtual environment if needed
if not python_path.exists():
    print("Creating virtual environment...")

    subprocess.run(
        [sys.executable, "-m", "venv", str(venv_directory)],
        check=True
    )

# Install dependencies
print("Installing dependencies...")

subprocess.run(
    [
        str(python_path),
        "-m",
        "pip",
        "install",
        "-r",
        str(project_directory / "requirements.txt")
    ],
    check=True
)

print("Setup complete!")

# Start the application
print("Starting Flask application...")
print("URL: http://localhost:8000")
print("Press Ctrl+C to stop the application.")

try:
    subprocess.run(
        [str(python_path), str(project_directory / "app.py")],
        cwd=project_directory,
        check=True
    )
except KeyboardInterrupt:
    print("\nApplication stopped.")