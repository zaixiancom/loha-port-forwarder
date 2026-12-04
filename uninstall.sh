#!/bin/sh
set -eu
PATH=/usr/sbin:/usr/bin:/sbin:/bin; export PATH
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
unset PYTHON PYTHONPATH PYTHONHOME PYTHONUSERBASE PYTHONSTARTUP PYTHONWARNINGS
exec python3 -I -S "$SCRIPT_DIR/src/loha/startup.py" loha.install --uninstall "$@"
