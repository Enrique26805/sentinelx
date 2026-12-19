#!/bin/sh
# Prepare the data volume, migrate the database, then start the API.
set -eu

if [ ! -f "$SENTINELX_DATA_DIR/siem/auth_events.jsonl" ]; then
    echo "No synthetic lab in $SENTINELX_DATA_DIR yet; generating it."
    python -m sentinelx.synthetic.generate
fi

python -m sentinelx.backend migrate

# Load the detection rules' alerts so the dashboard's queue is not empty.
# Safe to repeat: alerts already stored are skipped.
python - <<'PY'
from sentinelx.backend import services
from sentinelx.backend.config import get_settings
from sentinelx.backend.db import make_engine, make_session_factory

settings = get_settings()
engine = make_engine(settings.database_url)
with make_session_factory(engine)() as session:
    result = services.import_detection_alerts(session, settings.siem_dir)
print(f"Alerts: {result.created} new, {result.skipped_duplicates} already stored.")
engine.dispose()
PY
exec python -m sentinelx.backend serve --host 0.0.0.0 --port 8000
