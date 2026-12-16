# Device version distribution

Migration 0012 adds nullable app_version (TEXT) and app_version_updated_at
(TIMESTAMPTZ). No default, backfill or table rewrite. PostgreSQL still takes a
brief ACCESS EXCLUSIVE lock. If it cannot acquire the lock in two seconds, retry
the migration when contention has cleared. Apply before starting the new binary.
Older binaries can continue to use the expanded schema.

The Hub accepts the leading User-Agent product AgenTeam/<version> or
AgenTeam-Updater/<version> (the running version sent by the desktop updater).
Both accept SemVer prereleases, exclude build metadata and cap the version at
32 bytes. The Hub records it on successful SMS or email verification, bearer
authentication (including /v1/me/llm-catalog, admin and desktop update requests)
or refresh rotation. Each write has a 200 ms timeout. Failures only log a warning.
This is self-reported telemetry, never an authorization or
update eligibility signal. A valid observation records the Hub time on first
report, change (including downgrade), missing timestamp or after six hours.
Missing or invalid user agents and failed writes leave the previous value intact.
Only the version is stored. A NULL version means no accepted report yet.

Run on a read replica where possible. Counts are device records, not users or
unique installations. Windows use last_seen_at (throttled activity), independently
of the version observation time. The unreported row is included in the totals.

~~~sql
BEGIN READ ONLY;
SELECT CASE WHEN GROUPING(app_version) = 1 THEN '(all)'
            ELSE COALESCE(app_version, '(unreported)') END AS version,
       COUNT(*) AS devices,
       COUNT(*) FILTER (WHERE last_seen_at >= now() - interval '7 days') AS active_7d,
       COUNT(*) FILTER (WHERE last_seen_at >= now() - interval '30 days') AS active_30d,
       COUNT(*) FILTER (WHERE app_version IS NULL) AS unreported,
       MAX(app_version_updated_at) AS latest_report
FROM devices
WHERE revoked_at IS NULL
GROUP BY GROUPING SETS ((app_version), ())
ORDER BY GROUPING(app_version), devices DESC;
COMMIT;
~~~

The default excludes revoked devices. Remove the revoked_at filter for all
historical device records. The latest observed version may predate the last
activity if a later request did not report a valid version.
