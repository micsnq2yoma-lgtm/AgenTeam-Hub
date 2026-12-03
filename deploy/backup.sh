#!/usr/bin/env sh
# Daily logical backup of the Hub database. Example cron (as the deploy user):
#   17 3 * * * cd /opt/agenteam-hub && ./deploy/backup.sh >> backups/backup.log 2>&1
# Ship ./backups to object storage (OSS / any S3) with your tool of choice.
set -eu
# Dumps contain member identifiers; keep them readable by the owner only.
umask 077
mkdir -p backups
ts=$(date -u +%Y%m%dT%H%M%SZ)
# Private transcripts and single-use grants expire independently of backups.
# Keep their table definitions so the restored database can accept new jobs.
docker compose exec -T postgres pg_dump -U hub -d hub --format=custom \
    --exclude-table-data=public.speech_jobs \
    --exclude-table-data=public.speech_blob_grants > "backups/hub-$ts.dump"
find backups -name 'hub-*.dump' -mtime +14 -delete
echo "backup ok: backups/hub-$ts.dump"
