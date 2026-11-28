#!/bin/sh
cd "$(dirname "$0")" || exit 1
for python in /opt/homebrew/bin/python3 /usr/local/bin/python3 python3; do
    if "$python" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
        exec "$python" ledger.py start
    fi
done
echo "Exposure Ledger needs Python 3.11 or newer. Install Python, then open this launcher again."
printf "Press Return to close. "
read -r answer
exit 1
