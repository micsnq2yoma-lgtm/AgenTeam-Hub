# Device App Version Tracking (`devices.app_version`)

AgenTeam desktop clients send `User-Agent: AgenTeam/<semver> (<platform>)` (for example `AgenTeam/0.8.19 (windows-x86_64)`). `AgenTeam-Hub` records the validated SemVer string on each device row so operators can monitor online version adoption without adding a separate telemetry endpoint.

## Schema Fields

Added in `crates/hub/migrations/0012_device_app_version.sql` as nullable metadata-only columns (`ALTER TABLE devices ADD COLUMN IF NOT EXISTS ...`):

| Column | Type | Nullable | Meaning |
| --- | --- | --- | --- |
| `app_version` | `TEXT` | Yes | Last validated SemVer version observed from `User-Agent` (e.g. `0.8.19`, `0.8.20-beta.1`). `NULL` for legacy clients or devices that have not reported a valid AgenTeam `User-Agent`. |
| `app_version_updated_at` | `TIMESTAMPTZ` | Yes | Timestamp when `app_version` was last written or refreshed. |

Existing columns commonly used alongside version analytics:

- `last_seen_at` (`TIMESTAMPTZ`): Last authenticated activity or token refresh timestamp (throttled at 60 seconds).
- `revoked_at` (`TIMESTAMPTZ`): `NULL` for active devices; non-`NULL` once logged out or superseded.
- `platform` (`TEXT`): Registered device platform (`windows`, `macos`, `linux`, etc.).

## Ingestion & Anti-Write-Amplification Rules

- **Strict parsing (`crates/hub/src/user_agent.rs`)**: Requires the `AgenTeam/` prefix and a strict 3-part SemVer (`MAJOR.MINOR.PATCH` with optional valid pre-release suffix), max length 32 bytes, ASCII `[0-9A-Za-z.-]` only, rejecting any control characters. Missing or invalid headers silently yield `None` and never reject a request or overwrite an existing valid `app_version`.
- **Entry points**: All Bearer-authenticated routes (`Authed`, `Admin`, and `desktop_updates::auth::authenticate_request`), token refresh (`POST /v1/auth/refresh`), and initial login (`POST /v1/auth/sms/verify`, `POST /v1/auth/email/verify`).
- **Low-frequency write throttling**: Writes occur only when `app_version` changes (including `NULL -> <version>`), `app_version_updated_at IS NULL`, or `app_version_updated_at` is at least **6 hours** old (`AuthPolicy::app_version_refresh_interval_seconds = 21600`). Authenticated requests perform an in-memory fast-path check against the already-loaded `Device` row before issuing any `UPDATE`, and `PgStore` enforces the same guard atomically in SQL. Any database write error is logged as a warning and never blocks the primary request.

## Read-Only Analytics SQL

All queries below are strictly read-only (`SELECT`) and filter `revoked_at IS NULL` by default to count active (non-revoked) devices.

### 1. Version Distribution Across All Active Devices (Including Unreported)

```sql
SELECT
    COALESCE(app_version, '<unreported>') AS app_version,
    COUNT(*) AS total_devices,
    COUNT(*) FILTER (WHERE last_seen_at >= NOW() - INTERVAL '7 days') AS active_7d_devices,
    COUNT(*) FILTER (WHERE last_seen_at >= NOW() - INTERVAL '30 days') AS active_30d_devices,
    ROUND(100.0 * COUNT(*) / NULLIF(SUM(COUNT(*)) OVER (), 0), 2) AS pct_of_total
FROM devices
WHERE revoked_at IS NULL
GROUP BY app_version
ORDER BY active_7d_devices DESC, total_devices DESC, app_version DESC;
```

### 2. Active Devices by Version (Last 7 Days / Last 30 Days)

```sql
-- Last 7 days active devices
SELECT
    COALESCE(app_version, '<unreported>') AS app_version,
    COUNT(*) AS active_devices,
    COUNT(DISTINCT user_id) AS active_users,
    ROUND(100.0 * COUNT(*) / NULLIF(SUM(COUNT(*)) OVER (), 0), 2) AS pct_of_active
FROM devices
WHERE revoked_at IS NULL
  AND last_seen_at >= NOW() - INTERVAL '7 days'
GROUP BY app_version
ORDER BY active_devices DESC, app_version DESC;

-- Last 30 days active devices
SELECT
    COALESCE(app_version, '<unreported>') AS app_version,
    COUNT(*) AS active_devices,
    COUNT(DISTINCT user_id) AS active_users,
    ROUND(100.0 * COUNT(*) / NULLIF(SUM(COUNT(*)) OVER (), 0), 2) AS pct_of_active
FROM devices
WHERE revoked_at IS NULL
  AND last_seen_at >= NOW() - INTERVAL '30 days'
GROUP BY app_version
ORDER BY active_devices DESC, app_version DESC;
```

### 3. Platform x Version Breakdown (Last 30 Days Active)

```sql
SELECT
    platform,
    COALESCE(app_version, '<unreported>') AS app_version,
    COUNT(*) AS active_30d_devices
FROM devices
WHERE revoked_at IS NULL
  AND last_seen_at >= NOW() - INTERVAL '30 days'
GROUP BY platform, app_version
ORDER BY platform ASC, active_30d_devices DESC, app_version DESC;
```

### 4. Unreported Version Summary (`app_version IS NULL`)

```sql
SELECT
    COUNT(*) AS total_active_devices,
    COUNT(*) FILTER (WHERE app_version IS NULL) AS unreported_total,
    COUNT(*) FILTER (WHERE app_version IS NULL AND last_seen_at >= NOW() - INTERVAL '7 days') AS unreported_active_7d,
    COUNT(*) FILTER (WHERE app_version IS NULL AND last_seen_at >= NOW() - INTERVAL '30 days') AS unreported_active_30d
FROM devices
WHERE revoked_at IS NULL;
```
