#!/bin/sh
# Prepare the data volume, migrate the database, then start the API.
set -eu

if [ ! -f "$SENTINELX_DATA_DIR/siem/auth_events.jsonl" ]; then
    echo "No synthetic lab in $SENTINELX_DATA_DIR yet; generating it."
    python -m sentinelx.synthetic.generate
fi

python -m sentinelx.backend migrate
exec python -m sentinelx.backend serve --host 0.0.0.0 --port 8000
