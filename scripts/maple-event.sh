#!/bin/sh
unset PYTHONHOME PYTHONUSERBASE
PYTHONPATH=/opt/maple
export PYTHONPATH
exec /opt/maple-venv/bin/python3 -P -s /opt/maple/scripts/session_event.py "$@"
