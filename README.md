# SQL Telemetry, Detection & Automation

50 SQL recipes for hunting and detecting threats in data-lake logs. Most examples use **BigQuery**, **Snowflake**, or **AWS Athena** — the three platforms where SOC teams most commonly land logs at scale. Where syntax differs between platforms, I include the alternatives inline.

Sections:
- **Telemetry** (1–20) — read JSON, CSV, partitioned CloudTrail; parse, window, join, aggregate.
- **Detection** (21–35) — failed-login burst, impossible travel, IAM user creation, GCP SA key, Snowflake login anomaly, beaconing query patterns.
- **Automation** (36–50) — views, scheduled queries, tasks, UDFs, stored procedures, row policies, exports.

---

## Table of contents

| # | Recipe |
|---|---|
| 1 | [Basic select with time filter](#1-basic-select-with-time-filter) |
| 2 | [Filter on a partition column](#2-filter-on-a-partition-column) |
| 3 | [Parse a JSON column](#3-parse-a-json-column) |
| 4 | [Read CSV staged in cloud storage](#4-read-csv-staged-in-cloud-storage) |
| 5 | [Bucket by time with DATE_TRUNC](#5-bucket-by-time-with-date_trunc) |
| 6 | [Window functions LAG/LEAD](#6-window-functions-laglead) |
| 7 | [CTE chains with WITH](#7-cte-chains-with-with) |
| 8 | [UNION across log tables](#8-union-across-log-tables) |
| 9 | [Cross-table JOIN](#9-cross-table-join) |
| 10 | [EXISTS subquery for membership tests](#10-exists-subquery-for-membership-tests) |
| 11 | [JavaScript UDF for entropy](#11-javascript-udf-for-entropy) |
| 12 | [Athena CloudTrail partitioned table](#12-athena-cloudtrail-partitioned-table) |
| 13 | [BigQuery GCP audit logs](#13-bigquery-gcp-audit-logs) |
| 14 | [Snowflake LOGIN_HISTORY view](#14-snowflake-login_history-view) |
| 15 | [REGEXP_EXTRACT to pull a field](#15-regexp_extract-to-pull-a-field) |
| 16 | [Top-N source IPs](#16-top-n-source-ips) |
| 17 | [APPROX_COUNT_DISTINCT for cardinality](#17-approx_count_distinct-for-cardinality) |
| 18 | [Recursive CTE for process tree](#18-recursive-cte-for-process-tree) |
| 19 | [PIVOT EVENTS into columns](#19-pivot-events-into-columns) |
| 20 | [Time-bucketed counts per host](#20-time-bucketed-counts-per-host) |
| 21 | [Failed-login burst from one IP](#21-failed-login-burst-from-one-ip) |
| 22 | [Impossible travel via haversine](#22-impossible-travel-via-haversine) |
| 23 | [AWS IAM user creation](#23-aws-iam-user-creation) |
| 24 | [AWS access key issued](#24-aws-access-key-issued) |
| 25 | [GCP service account key created](#25-gcp-service-account-key-created) |
| 26 | [Snowflake login from new country](#26-snowflake-login-from-new-country) |
| 27 | [Large data egress in Snowflake](#27-large-data-egress-in-snowflake) |
| 28 | [Bursty / unusual query patterns](#28-bursty--unusual-query-patterns) |
| 29 | [Off-hours admin actions](#29-off-hours-admin-actions) |
| 30 | [New cloud admin role assignment](#30-new-cloud-admin-role-assignment) |
| 31 | [Stale credentials (no use in N days)](#31-stale-credentials-no-use-in-n-days) |
| 32 | [Mailbox forwarding to external domain](#32-mailbox-forwarding-to-external-domain) |
| 33 | [Rare user + host pair](#33-rare-user--host-pair) |
| 34 | [Sudden surge in failed logins](#34-sudden-surge-in-failed-logins) |
| 35 | [Anomalous query duration](#35-anomalous-query-duration) |
| 36 | [CREATE VIEW for reuse](#36-create-view-for-reuse) |
| 37 | [Materialized view for performance](#37-materialized-view-for-performance) |
| 38 | [Scheduled query in BigQuery](#38-scheduled-query-in-bigquery) |
| 39 | [Snowflake TASK + STREAM](#39-snowflake-task--stream) |
| 40 | [Athena scheduled via Step Functions](#40-athena-scheduled-via-step-functions) |
| 41 | [User-defined function (UDF) for IP-in-CIDR](#41-user-defined-function-udf-for-ip-in-cidr) |
| 42 | [Stored procedure in Snowflake](#42-stored-procedure-in-snowflake) |
| 43 | [Row Access Policy in Snowflake](#43-row-access-policy-in-snowflake) |
| 44 | [Column masking for PII](#44-column-masking-for-pii) |
| 45 | [Query History monitoring](#45-query-history-monitoring) |
| 46 | [Export results to GCS/S3/Blob](#46-export-results-to-gcss3blob) |
| 47 | [Pub/Sub trigger from scheduled query](#47-pubsub-trigger-from-scheduled-query) |
| 48 | [Partition pruning for cost](#48-partition-pruning-for-cost) |
| 49 | [Clustering keys for hot filters](#49-clustering-keys-for-hot-filters) |
| 50 | [Composed detection + enrichment](#50-composed-detection--enrichment) |

---

## Telemetry

### 1. Basic select with time filter

```sql
-- BigQuery
SELECT timestamp, user_id, ip_address, action
FROM `your-project.logs.auth`
WHERE timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)
ORDER BY timestamp DESC
LIMIT 100;
```

**Sample output:**
```
timestamp                  user_id   ip_address       action
2026-05-23T09:11:09Z       jdoe     10.0.4.27        login_success
```

**Tuning:** put the time filter first to enable partition pruning. Without it BigQuery scans the entire table — expensive at scale.

---

### 2. Filter on a partition column

```sql
-- Athena (Hive-style partitioning)
SELECT eventTime, eventName, userIdentity.userName
FROM cloudtrail_logs
WHERE partition_date = DATE_FORMAT(CURRENT_DATE, '%Y/%m/%d')
  AND eventName = 'ConsoleLogin'
LIMIT 100;
```

**Tuning:** always include the partition column in `WHERE` for CloudTrail-style tables. Athena charges per-byte scanned; partition pruning is the difference between $0.01 and $50 per query.

---

### 3. Parse a JSON column

```sql
-- BigQuery — JSON_VALUE for scalars, JSON_QUERY for objects
SELECT
    timestamp,
    JSON_VALUE(payload, '$.user.id') AS user_id,
    JSON_VALUE(payload, '$.source.ip') AS source_ip,
    JSON_VALUE(payload, '$.event.outcome') AS outcome
FROM `your-project.logs.app_events`
WHERE JSON_VALUE(payload, '$.event.outcome') = 'failure';

-- Snowflake — VARIANT type
SELECT
    timestamp,
    payload:user.id::STRING AS user_id,
    payload:source.ip::STRING AS source_ip,
    payload:event.outcome::STRING AS outcome
FROM logs.app_events
WHERE payload:event.outcome::STRING = 'failure';

-- Athena — json_extract / json_extract_scalar
SELECT
    timestamp,
    json_extract_scalar(payload, '$.user.id') AS user_id,
    json_extract_scalar(payload, '$.source.ip') AS source_ip
FROM logs.app_events
WHERE json_extract_scalar(payload, '$.event.outcome') = 'failure';
```

**Tuning:** in Snowflake, `payload:user.id::STRING` is much faster than `GET_PATH(payload, 'user.id')` for nested access.

---

### 4. Read CSV staged in cloud storage

```sql
-- Snowflake — read directly from a stage without loading
SELECT $1 AS ts, $2 AS user, $3 AS ip, $4 AS outcome
FROM @my_stage/logins.csv
(FILE_FORMAT => (TYPE = CSV FIELD_OPTIONALLY_ENCLOSED_BY='"' SKIP_HEADER=1))
WHERE $4 = 'failure';

-- BigQuery — external table over GCS CSV
CREATE EXTERNAL TABLE logs.csv_logins
OPTIONS (
    format = 'CSV',
    uris = ['gs://your-bucket/logins/*.csv'],
    skip_leading_rows = 1
);

SELECT * FROM logs.csv_logins WHERE outcome = 'failure';
```

**Tuning:** for one-time analysis, both Snowflake `@stage` and BigQuery external tables avoid the load step entirely.

---

### 5. Bucket by time with DATE_TRUNC

```sql
SELECT
    DATE_TRUNC(timestamp, MINUTE) AS minute,    -- BigQuery
    -- DATE_TRUNC('MINUTE', timestamp) for Snowflake/Athena
    src_ip,
    COUNT(*) AS failures
FROM `project.logs.auth`
WHERE outcome = 'failure'
  AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)
GROUP BY 1, 2
ORDER BY 1, 3 DESC;
```

**Sample output:**
```
minute                     src_ip         failures
2026-05-23T09:11:00Z       185.220.101.34  47
```

**Tuning:** `TIMESTAMP_TRUNC` is the BigQuery alias for `DATE_TRUNC` on timestamps. Use it when you need seconds-level precision.

---

### 6. Window functions LAG/LEAD

```sql
SELECT
    timestamp,
    user_id,
    src_ip,
    LAG(src_ip) OVER (PARTITION BY user_id ORDER BY timestamp) AS prev_ip,
    LAG(timestamp) OVER (PARTITION BY user_id ORDER BY timestamp) AS prev_time
FROM `project.logs.auth`
WHERE outcome = 'success'
  AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)
ORDER BY user_id, timestamp;
```

**Sample output:** each row carries the *previous* `src_ip` and `timestamp` for the same user — useful for delta computations.

**Tuning:** for "where did the user log in just before this," `LAG` is the right tool; for "the next event," `LEAD`.

---

### 7. CTE chains with WITH

```sql
WITH failures AS (
    SELECT src_ip, COUNT(*) AS cnt
    FROM `project.logs.auth`
    WHERE outcome = 'failure'
      AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)
    GROUP BY src_ip
),
suspicious AS (
    SELECT * FROM failures WHERE cnt > 10
)
SELECT s.src_ip, s.cnt, g.country
FROM suspicious s
LEFT JOIN `project.lookups.geoip` g
  ON s.src_ip BETWEEN g.start_ip AND g.end_ip;
```

**Tuning:** CTEs make complex SQL readable. They don't materialize — the planner inlines them. For BigQuery, this is usually fine; for Snowflake, sometimes `WITH RESULT_CACHE` helps.

---

### 8. UNION across log tables

```sql
SELECT 'auth' AS source, timestamp, src_ip, user_id, NULL AS http_status
FROM `project.logs.auth` WHERE outcome = 'failure'
UNION ALL
SELECT 'webserver' AS source, timestamp, src_ip, NULL AS user_id, status AS http_status
FROM `project.logs.webserver` WHERE status >= 400
ORDER BY timestamp DESC
LIMIT 100;
```

**Tuning:** `UNION ALL` preserves duplicates and is much faster than `UNION` (which dedupes). Use `UNION ALL` unless you specifically need dedup.

---

### 9. Cross-table JOIN

```sql
SELECT
    a.timestamp,
    a.user_id,
    a.src_ip,
    u.department,
    u.job_title
FROM `project.logs.auth` a
LEFT JOIN `project.dimensions.users` u
  ON a.user_id = u.user_id
WHERE a.outcome = 'failure'
  AND a.timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR);
```

**Tuning:** for hot lookups, denormalize at ingest time. Joining a billion-row log against a small dimension table on every query is expensive.

---

### 10. EXISTS subquery for membership tests

```sql
SELECT *
FROM `project.logs.auth` a
WHERE EXISTS (
    SELECT 1 FROM `project.threat_intel.bad_ips` b
    WHERE b.ip = a.src_ip
)
AND a.timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY);
```

**Tuning:** EXISTS short-circuits — faster than `IN (SELECT ...)` when the subquery has many rows.

---

### 11. JavaScript UDF for entropy

```sql
-- BigQuery
CREATE TEMP FUNCTION entropy(s STRING) RETURNS FLOAT64
LANGUAGE js AS """
    if (!s || s.length === 0) return 0;
    const freq = {};
    for (const c of s) freq[c] = (freq[c] || 0) + 1;
    return -Object.values(freq).reduce((acc, c) => {
        const p = c / s.length;
        return acc + p * Math.log2(p);
    }, 0);
""";

SELECT query, entropy(SPLIT(query, '.')[OFFSET(0)]) AS label_entropy
FROM `project.logs.dns`
WHERE LENGTH(SPLIT(query, '.')[OFFSET(0)]) >= 12
HAVING label_entropy > 3.7;
```

**Tuning:** UDFs make the query slightly slower per row. For very hot fields, compute entropy at ingest time instead.

---

### 12. Athena CloudTrail partitioned table

```sql
SELECT eventTime, eventName, sourceIPAddress, userIdentity.arn AS actor
FROM cloudtrail_logs
WHERE partition_date >= DATE_FORMAT(CURRENT_DATE - INTERVAL '7' DAY, '%Y/%m/%d')
  AND eventName IN ('CreateUser', 'CreateAccessKey', 'AttachUserPolicy');
```

**Tuning:** assumes a partitioned `cloudtrail_logs` table. Build via `MSCK REPAIR TABLE cloudtrail_logs` after creating, or use a Glue Crawler for automatic partition registration.

---

### 13. BigQuery GCP audit logs

```sql
SELECT
    timestamp,
    protopayload_auditlog.authenticationInfo.principalEmail AS actor,
    protopayload_auditlog.methodName AS method,
    resource.labels.project_id AS project_id
FROM `your-project.audit_logs.cloudaudit_googleapis_com_activity_*`
WHERE _PARTITIONTIME >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)
  AND protopayload_auditlog.methodName LIKE 'google.iam.admin.v1.%'
ORDER BY timestamp DESC;
```

**Tuning:** GCP audit logs are partitioned by ingestion time (`_PARTITIONTIME`). Always filter on it.

---

### 14. Snowflake LOGIN_HISTORY view

```sql
SELECT
    USER_NAME,
    EVENT_TIMESTAMP,
    CLIENT_IP,
    REPORTED_CLIENT_TYPE,
    IS_SUCCESS,
    FIRST_AUTHENTICATION_FACTOR
FROM SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY
WHERE EVENT_TIMESTAMP > DATEADD(hour, -1, CURRENT_TIMESTAMP())
  AND IS_SUCCESS = 'NO';
```

**Tuning:** ACCOUNT_USAGE views are read-only and have ~45 minute ingest lag. For real-time alerting, use `INFORMATION_SCHEMA.LOGIN_HISTORY` instead (shorter retention).

---

### 15. REGEXP_EXTRACT to pull a field

```sql
-- BigQuery
SELECT
    timestamp,
    REGEXP_EXTRACT(message, r'from (\d+\.\d+\.\d+\.\d+)') AS src_ip,
    REGEXP_EXTRACT(message, r'user (\S+)') AS user
FROM `project.logs.auth_raw`
WHERE message LIKE '%Failed password%';

-- Snowflake
SELECT
    REGEXP_SUBSTR(message, 'from ([\\d.]+)', 1, 1, 'e', 1) AS src_ip,
    REGEXP_SUBSTR(message, 'user (\\S+)', 1, 1, 'e', 1) AS user
FROM logs.auth_raw
WHERE message LIKE '%Failed password%';
```

**Tuning:** column extracts at ingest time beat per-query regex. Define a view that pre-extracts to clean columns.

---

### 16. Top-N source IPs

```sql
SELECT src_ip, COUNT(*) AS failures
FROM `project.logs.auth`
WHERE outcome = 'failure'
  AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)
GROUP BY src_ip
ORDER BY failures DESC
LIMIT 10;
```

**Sample output:**
```
src_ip          failures
185.220.101.34  142
198.51.100.7    87
```

**Tuning:** standard `GROUP BY` + `ORDER BY` + `LIMIT` is fine for top-10 of a few million rows. For billions, use approximate top-K functions.

---

### 17. APPROX_COUNT_DISTINCT for cardinality

```sql
-- BigQuery
SELECT
    src_ip,
    APPROX_COUNT_DISTINCT(user_id) AS user_count
FROM `project.logs.auth`
WHERE timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)
GROUP BY src_ip
HAVING user_count > 10;
```

**Tuning:** `APPROX_COUNT_DISTINCT` uses HLL and is ~10x faster than exact `COUNT(DISTINCT)`. Accuracy is ~98%, good enough for detection thresholds.

---

### 18. Recursive CTE for process tree

```sql
WITH RECURSIVE process_tree AS (
    SELECT process_id, parent_id, image, 0 AS depth
    FROM `project.logs.processes`
    WHERE process_id = 7124
    UNION ALL
    SELECT p.process_id, p.parent_id, p.image, t.depth + 1
    FROM `project.logs.processes` p
    INNER JOIN process_tree t ON p.process_id = t.parent_id
    WHERE t.depth < 10
)
SELECT * FROM process_tree ORDER BY depth DESC;
```

**Tuning:** Recursive CTEs work in Snowflake and BigQuery (BigQuery requires `RECURSIVE` syntax). Athena doesn't support them — use multiple JOINs instead.

---

### 19. PIVOT events into columns

```sql
-- BigQuery
SELECT *
FROM (
    SELECT user_id, action, timestamp
    FROM `project.logs.auth`
    WHERE timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)
)
PIVOT (
    COUNT(timestamp)
    FOR action IN ('login_success', 'login_failure', 'password_change')
);
```

**Sample output:**
```
user_id  login_success  login_failure  password_change
jdoe     42             3              0
```

**Tuning:** PIVOT is great for sparse event-type tables → dense per-user feature matrices for ML.

---

### 20. Time-bucketed counts per host

```sql
SELECT
    DATE_TRUNC(timestamp, HOUR) AS hour,
    host,
    COUNT(*) AS events
FROM `project.logs.processes`
WHERE timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 24 HOUR)
GROUP BY 1, 2
ORDER BY 1, 3 DESC;
```

**Sample output:**
```
hour                      host          events
2026-05-23T09:00:00Z     WIN10-LAB-02  1247
```

**Tuning:** for "find hosts with anomalous activity," use this as a baseline then compare to per-host avg/stddev — see #34.

---

## Detection

### 21. Failed-login burst from one IP

```sql
WITH bucketed AS (
    SELECT
        src_ip,
        DATE_TRUNC(timestamp, MINUTE) AS minute,
        COUNT(*) AS failures,
        COUNT(DISTINCT user_id) AS users
    FROM `project.logs.auth`
    WHERE outcome = 'failure'
      AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)
    GROUP BY 1, 2
)
SELECT * FROM bucketed
WHERE failures > 10 AND users > 5
ORDER BY minute DESC, failures DESC;
```

**Sample output:**
```
src_ip           minute                    failures  users
185.220.101.34   2026-05-23T09:11:00Z     47        12
```

**Tuning:** the per-minute bucket distinguishes burst (concentrated) from drip (spread over hours).

---

### 22. Impossible travel via haversine

```sql
WITH events AS (
    SELECT
        user_id,
        timestamp,
        src_ip,
        latitude AS lat,
        longitude AS lon,
        country,
        LAG(timestamp) OVER (PARTITION BY user_id ORDER BY timestamp) AS prev_time,
        LAG(latitude) OVER (PARTITION BY user_id ORDER BY timestamp) AS prev_lat,
        LAG(longitude) OVER (PARTITION BY user_id ORDER BY timestamp) AS prev_lon,
        LAG(country) OVER (PARTITION BY user_id ORDER BY timestamp) AS prev_country
    FROM `project.logs.signins`
    WHERE outcome = 'success'
      AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)
),
calculated AS (
    SELECT
        *,
        TIMESTAMP_DIFF(timestamp, prev_time, SECOND) / 3600.0 AS hours,
        -- Haversine in pure SQL
        2 * 6371 * ASIN(SQRT(
            POWER(SIN(((lat - prev_lat) * ACOS(-1) / 180) / 2), 2) +
            COS(prev_lat * ACOS(-1) / 180) * COS(lat * ACOS(-1) / 180) *
            POWER(SIN(((lon - prev_lon) * ACOS(-1) / 180) / 2), 2)
        )) AS km
    FROM events
    WHERE prev_time IS NOT NULL AND country != prev_country
)
SELECT user_id, timestamp, prev_country, country, hours, km, km / hours AS speed_kmh
FROM calculated
WHERE hours > 0 AND km / hours > 800;
```

**Sample output:**
```
user_id  timestamp            prev_country  country  hours  km    speed_kmh
jdoe     2026-05-23T09:11Z   US            Russia   0.27   9100  33700
```

**Tuning:** wrap haversine in a UDF (see #41) for readability across many queries.

---

### 23. AWS IAM user creation

```sql
SELECT
    eventTime,
    userIdentity.userName AS actor,
    sourceIPAddress,
    requestParameters.userName AS new_user,
    awsRegion
FROM cloudtrail_logs
WHERE partition_date >= DATE_FORMAT(CURRENT_DATE - INTERVAL '1' DAY, '%Y/%m/%d')
  AND eventSource = 'iam.amazonaws.com'
  AND eventName = 'CreateUser';
```

**Sample output:**
```
eventTime     actor          sourceIPAddress  new_user        awsRegion
...           ci-deployer    198.51.100.7    ci-helper-2     us-east-1
```

**Tuning:** combine with `CreateAccessKey` and `AttachUserPolicy` events within a 60-second window — that sequence is the typical persistence chain.

---

### 24. AWS access key issued

```sql
SELECT eventTime, userIdentity.userName, sourceIPAddress,
       requestParameters.userName AS target_user
FROM cloudtrail_logs
WHERE eventName = 'CreateAccessKey'
  AND partition_date >= DATE_FORMAT(CURRENT_DATE - INTERVAL '1' DAY, '%Y/%m/%d')
  AND userIdentity.type != 'AWSService';
```

**Tuning:** `userIdentity.type` lets you exclude internal AWS services that legitimately rotate keys.

---

### 25. GCP service account key created

```sql
SELECT
    timestamp,
    protopayload_auditlog.authenticationInfo.principalEmail AS actor,
    protopayload_auditlog.resourceName AS target_sa
FROM `your-project.audit_logs.cloudaudit_googleapis_com_activity_*`
WHERE _PARTITIONTIME >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)
  AND protopayload_auditlog.methodName = 'google.iam.admin.v1.CreateServiceAccountKey'
  AND NOT REGEXP_CONTAINS(
      protopayload_auditlog.authenticationInfo.principalEmail,
      r'@.*\.iam\.gserviceaccount\.com$'
  );
```

**Tuning:** the regex exclusion drops service-account-to-service-account key creation (often legitimate CI/CD). Tune to your environment.

---

### 26. Snowflake login from new country

```sql
WITH recent AS (
    SELECT USER_NAME, EVENT_TIMESTAMP, CLIENT_IP, GEO_COUNTRY(CLIENT_IP) AS country
    FROM SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY
    WHERE EVENT_TIMESTAMP > DATEADD(day, -1, CURRENT_TIMESTAMP())
      AND IS_SUCCESS = 'YES'
),
baseline AS (
    SELECT USER_NAME, GEO_COUNTRY(CLIENT_IP) AS country
    FROM SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY
    WHERE EVENT_TIMESTAMP BETWEEN DATEADD(day, -91, CURRENT_TIMESTAMP())
                              AND DATEADD(day,  -1, CURRENT_TIMESTAMP())
      AND IS_SUCCESS = 'YES'
    GROUP BY 1, 2
)
SELECT r.USER_NAME, r.EVENT_TIMESTAMP, r.CLIENT_IP, r.country AS new_country
FROM recent r
LEFT JOIN baseline b ON r.USER_NAME = b.USER_NAME AND r.country = b.country
WHERE b.country IS NULL;
```

**Tuning:** `GEO_COUNTRY` is a placeholder for your GeoIP UDF — see #41.

---

### 27. Large data egress in Snowflake

```sql
SELECT
    USER_NAME,
    START_TIME,
    QUERY_TEXT,
    ROWS_PRODUCED,
    BYTES_TRANSFERRED_OUT
FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
WHERE START_TIME > DATEADD(day, -1, CURRENT_TIMESTAMP())
  AND BYTES_TRANSFERRED_OUT > 1000000000   -- 1 GB+
ORDER BY BYTES_TRANSFERRED_OUT DESC;
```

**Sample output:**
```
USER_NAME  START_TIME             QUERY_TEXT             ROWS_PRODUCED  BYTES_TRANSFERRED_OUT
JDOE       2026-05-23T09:11:09Z  SELECT * FROM ...      4500000        12000000000
```

**Tuning:** the noise filter is large bulk exports to your own ETL. Build a per-user baseline and alert on > 5x.

---

### 28. Bursty / unusual query patterns

```sql
SELECT
    USER_NAME,
    DATE_TRUNC('MINUTE', START_TIME) AS minute,
    COUNT(*) AS queries
FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
WHERE START_TIME > DATEADD(hour, -1, CURRENT_TIMESTAMP())
GROUP BY 1, 2
HAVING queries > 200;
```

**Tuning:** 200 queries/minute is unusual unless someone's running a benchmark. Pair with `QUERY_TYPE` filter to focus on SELECTs.

---

### 29. Off-hours admin actions

```sql
SELECT eventTime, userIdentity.userName, eventName, sourceIPAddress
FROM cloudtrail_logs
WHERE partition_date >= DATE_FORMAT(CURRENT_DATE - INTERVAL '7' DAY, '%Y/%m/%d')
  AND eventSource = 'iam.amazonaws.com'
  AND (HOUR(eventTime) < 7 OR HOUR(eventTime) > 19)
  AND userIdentity.type = 'IAMUser';
```

**Tuning:** filter to AWS Org root or production accounts only — dev accounts often see legit off-hours admin work.

---

### 30. New cloud admin role assignment

```sql
-- BigQuery — Entra ID audit logs ingested into BigQuery
SELECT
    timestamp,
    actor,
    target_user,
    role_name
FROM `project.logs.entra_audit`
WHERE timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY)
  AND operation_name = 'Add member to role'
  AND role_name IN ('Global Administrator', 'Privileged Role Administrator', 'Security Administrator');
```

**Tuning:** include PIM eligible-assignment events in addition to active assignments.

---

### 31. Stale credentials (no use in N days)

```sql
SELECT
    USER_NAME,
    MAX(EVENT_TIMESTAMP) AS last_login
FROM SNOWFLAKE.ACCOUNT_USAGE.LOGIN_HISTORY
WHERE IS_SUCCESS = 'YES'
GROUP BY USER_NAME
HAVING MAX(EVENT_TIMESTAMP) < DATEADD(day, -90, CURRENT_TIMESTAMP());
```

**Sample output:**
```
USER_NAME           last_login
FORMER_EMPLOYEE     2026-01-15T...
```

**Tuning:** join with a list of currently-enabled users — disabled accounts shouldn't appear; if they do, that's a separate cleanup task.

---

### 32. Mailbox forwarding to external domain

```sql
SELECT
    timestamp,
    user_id,
    client_ip,
    JSON_VALUE(parameters, '$.ForwardTo') AS forward_to
FROM `project.logs.office_activity`
WHERE timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY)
  AND operation IN ('New-InboxRule', 'Set-InboxRule')
  AND JSON_VALUE(parameters, '$.ForwardTo') IS NOT NULL
  AND NOT REGEXP_CONTAINS(
      JSON_VALUE(parameters, '$.ForwardTo'),
      r'@(yourdomain\.com|onmicrosoft\.com)$'
  );
```

**Tuning:** maintain a CSV of your tenant's known domains; use a `WHERE NOT IN` against it instead of regex.

---

### 33. Rare user + host pair

```sql
WITH historical AS (
    SELECT user_id, host, MIN(timestamp) AS first_seen
    FROM `project.logs.signins`
    WHERE timestamp BETWEEN TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 91 DAY)
                        AND TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)
    GROUP BY 1, 2
),
recent AS (
    SELECT user_id, host
    FROM `project.logs.signins`
    WHERE timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)
    GROUP BY 1, 2
)
SELECT r.user_id, r.host
FROM recent r
LEFT JOIN historical h
  ON r.user_id = h.user_id AND r.host = h.host
WHERE h.user_id IS NULL;
```

**Tuning:** new user/host pair on a sensitive host (DC, finance server) is much more interesting than on a kiosk PC.

---

### 34. Sudden surge in failed logins

```sql
WITH per_hour AS (
    SELECT
        DATE_TRUNC(timestamp, HOUR) AS hour,
        COUNT(*) AS failures
    FROM `project.logs.auth`
    WHERE outcome = 'failure'
      AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 30 DAY)
    GROUP BY 1
),
stats AS (
    SELECT
        AVG(failures) AS avg_failures,
        STDDEV(failures) AS stddev_failures
    FROM per_hour
)
SELECT p.hour, p.failures, s.avg_failures, s.stddev_failures,
       (p.failures - s.avg_failures) / NULLIF(s.stddev_failures, 0) AS z_score
FROM per_hour p, stats s
WHERE p.failures > s.avg_failures + 3 * s.stddev_failures
  AND p.hour > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY);
```

**Sample output:**
```
hour                      failures  avg_failures  stddev_failures  z_score
2026-05-23T09:00:00Z     487       43.2          18.7             23.7
```

**Tuning:** Z-score > 3 is a classic anomaly threshold. Adjust based on your data's noise floor.

---

### 35. Anomalous query duration

```sql
SELECT
    USER_NAME,
    QUERY_TEXT,
    EXECUTION_TIME / 1000.0 AS seconds,
    ROWS_PRODUCED
FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
WHERE START_TIME > DATEADD(hour, -1, CURRENT_TIMESTAMP())
  AND EXECUTION_TIME > (
      SELECT AVG(EXECUTION_TIME) + 5 * STDDEV(EXECUTION_TIME)
      FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
      WHERE START_TIME > DATEADD(day, -7, CURRENT_TIMESTAMP())
  )
ORDER BY EXECUTION_TIME DESC;
```

**Tuning:** sudden long-running queries can indicate data exfiltration sweeps or attempts to lock tables.

---

## Automation

### 36. CREATE VIEW for reuse

```sql
CREATE OR REPLACE VIEW security.failed_logins_last_hour AS
SELECT timestamp, user_id, src_ip, outcome
FROM `project.logs.auth`
WHERE outcome = 'failure'
  AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR);
```

**Tuning:** views are computed at query time. For high-frequency access, prefer materialized views (see #37).

---

### 37. Materialized view for performance

```sql
-- BigQuery
CREATE MATERIALIZED VIEW security.daily_failures
PARTITION BY DATE(failure_day)
CLUSTER BY src_ip AS
SELECT
    DATE(timestamp) AS failure_day,
    src_ip,
    COUNT(*) AS count
FROM `project.logs.auth`
WHERE outcome = 'failure'
GROUP BY 1, 2;

-- Snowflake
CREATE MATERIALIZED VIEW security.daily_failures AS
SELECT DATE(timestamp) AS failure_day, src_ip, COUNT(*) AS count
FROM logs.auth
WHERE outcome = 'failure'
GROUP BY 1, 2;
```

**Tuning:** materialized views auto-refresh in Snowflake/BigQuery but with limitations — JOINs are restricted, ORDER BY isn't supported. Test before committing.

---

### 38. Scheduled query in BigQuery

In the BigQuery console: **Schedule → Create new scheduled query**. Or via API:

```sql
-- Set up the schedule via the bq CLI
bq query \
    --use_legacy_sql=false \
    --destination_table='project:security.failed_logins_daily' \
    --display_name='Daily failed logins' \
    --schedule='every 24 hours' \
    'SELECT DATE(timestamp) AS day, COUNT(*) AS failures FROM `project.logs.auth` WHERE outcome="failure" AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY) GROUP BY 1'
```

**Tuning:** route results to Pub/Sub for fan-out alerting (see #47).

---

### 39. Snowflake TASK + STREAM

Streams track row-level changes; tasks run SQL on a schedule.

```sql
CREATE STREAM auth_stream ON TABLE logs.auth;

CREATE TASK process_new_auth
    WAREHOUSE = security_wh
    SCHEDULE = '5 MINUTE'
WHEN SYSTEM$STREAM_HAS_DATA('auth_stream')
AS
INSERT INTO security.alerts
SELECT user_id, src_ip, CURRENT_TIMESTAMP() AS detected_at
FROM auth_stream
WHERE outcome = 'failure'
GROUP BY user_id, src_ip
HAVING COUNT(*) > 10;

ALTER TASK process_new_auth RESUME;
```

**Tuning:** STREAM consumption advances the stream cursor; you can't replay. Use `STREAM_HAS_DATA` to skip empty runs and save warehouse credits.

---

### 40. Athena scheduled via Step Functions

Step Functions state machine:

```json
{
  "Comment": "Run Athena query and notify SNS on hits",
  "StartAt": "Run query",
  "States": {
    "Run query": {
      "Type": "Task",
      "Resource": "arn:aws:states:::athena:startQueryExecution.sync",
      "Parameters": {
        "QueryString": "SELECT * FROM cloudtrail_logs WHERE eventName='CreateUser' AND partition_date >= DATE_FORMAT(CURRENT_DATE - INTERVAL '1' DAY, '%Y/%m/%d')",
        "WorkGroup": "primary",
        "ResultConfiguration": { "OutputLocation": "s3://athena-results/" }
      },
      "Next": "Notify"
    },
    "Notify": {
      "Type": "Task",
      "Resource": "arn:aws:states:::sns:publish",
      "Parameters": {
        "TopicArn": "arn:aws:sns:us-east-1:123:soc-alerts",
        "Message.$": "$.QueryExecution.ResultConfiguration.OutputLocation"
      },
      "End": true
    }
  }
}
```

Schedule via EventBridge cron.

**Tuning:** for results > 1 MB, point a Lambda at the S3 results and let it parse + push to your alerting channel.

---

### 41. User-defined function (UDF) for IP-in-CIDR

```sql
-- BigQuery — JavaScript UDF
CREATE OR REPLACE FUNCTION security.ip_in_cidr(ip STRING, cidr STRING)
RETURNS BOOL
LANGUAGE js AS """
    function ip_to_int(ip) {
        return ip.split('.').reduce((a, o) => (a << 8) + +o, 0) >>> 0;
    }
    const [net, bits] = cidr.split('/');
    const mask = -1 << (32 - +bits) >>> 0;
    return (ip_to_int(ip) & mask) === (ip_to_int(net) & mask);
""";

SELECT * FROM `project.logs.auth`
WHERE security.ip_in_cidr(src_ip, '185.220.100.0/22');
```

**Tuning:** for high volumes, BigQuery's built-in `NET.IPV4_FROM_INT64` + bitwise math is ~10x faster than the JS UDF.

---

### 42. Stored procedure in Snowflake

```sql
CREATE OR REPLACE PROCEDURE security.archive_old_alerts(days_to_keep INT)
RETURNS VARCHAR
LANGUAGE SQL
AS $$
BEGIN
    INSERT INTO security.alerts_archive
    SELECT * FROM security.alerts
    WHERE detected_at < DATEADD(day, -:days_to_keep, CURRENT_TIMESTAMP());

    DELETE FROM security.alerts
    WHERE detected_at < DATEADD(day, -:days_to_keep, CURRENT_TIMESTAMP());

    RETURN 'archived';
END
$$;

CALL security.archive_old_alerts(30);
```

**Tuning:** wrap in a transaction for atomicity: `BEGIN; ... COMMIT;`.

---

### 43. Row Access Policy in Snowflake

Restrict who can see which alerts:

```sql
CREATE OR REPLACE ROW ACCESS POLICY security.alerts_rls
AS (host STRING) RETURNS BOOLEAN ->
    CASE
        WHEN CURRENT_ROLE() = 'ROLE_SOC' THEN TRUE
        WHEN CURRENT_ROLE() = 'ROLE_AUDITOR' AND host LIKE 'audit-%' THEN TRUE
        ELSE FALSE
    END;

ALTER TABLE security.alerts ADD ROW ACCESS POLICY security.alerts_rls ON (host);
```

**Tuning:** RLS adds query-time overhead — keep policies simple. For complex visibility rules, prefer separate views per role.

---

### 44. Column masking for PII

```sql
CREATE OR REPLACE MASKING POLICY security.mask_user_id
AS (val STRING) RETURNS STRING ->
    CASE
        WHEN CURRENT_ROLE() IN ('ROLE_SOC', 'ROLE_IR') THEN val
        ELSE 'redacted'
    END;

ALTER TABLE logs.auth MODIFY COLUMN user_id SET MASKING POLICY security.mask_user_id;
```

**Tuning:** for fully reversible pseudonymization, use a deterministic hash with a tenant secret instead of plain redaction.

---

### 45. Query History monitoring

```sql
SELECT
    USER_NAME,
    QUERY_TEXT,
    EXECUTION_TIME,
    BYTES_SCANNED,
    CREDITS_USED_CLOUD_SERVICES
FROM SNOWFLAKE.ACCOUNT_USAGE.QUERY_HISTORY
WHERE START_TIME > DATEADD(day, -1, CURRENT_TIMESTAMP())
  AND BYTES_SCANNED > 1e10   -- > 10 GB scanned
ORDER BY BYTES_SCANNED DESC;
```

**Tuning:** add `QUERY_TAG` filter to focus on specific apps' queries. Tag queries from your detection pipelines so you can audit them separately.

---

### 46. Export results to GCS/S3/Blob

```sql
-- BigQuery
EXPORT DATA OPTIONS(
    uri = 'gs://your-bucket/alerts/*.csv',
    format = 'CSV',
    overwrite = true,
    header = true
) AS
SELECT * FROM security.daily_alerts;

-- Snowflake
COPY INTO @my_stage/alerts/
FROM security.daily_alerts
FILE_FORMAT = (TYPE = CSV);
```

**Tuning:** wildcard exports (`*.csv`) shard the output. Useful for large result sets.

---

### 47. Pub/Sub trigger from scheduled query

In BigQuery, configure a scheduled query to publish to Pub/Sub on completion:

```yaml
# DT API call
{
  "destinationDatasetId": "security",
  "destinationTableNameTemplate": "alerts_{run_date}",
  "query": "SELECT * FROM ...",
  "notificationPubsubTopic": "projects/your-project/topics/soc-alerts"
}
```

A Cloud Function subscribes to the topic and pages Slack/PagerDuty.

**Tuning:** include the BigQuery job ID in the Pub/Sub message so downstream consumers can fetch the actual results.

---

### 48. Partition pruning for cost

```sql
-- BAD: scans every partition
SELECT * FROM cloudtrail_logs WHERE eventName = 'ConsoleLogin';

-- GOOD: prunes to one day
SELECT * FROM cloudtrail_logs
WHERE partition_date = DATE_FORMAT(CURRENT_DATE, '%Y/%m/%d')
  AND eventName = 'ConsoleLogin';
```

**Tuning:** Athena will scan everything if you forget the partition filter. Always lead the WHERE clause with partition columns.

---

### 49. Clustering keys for hot filters

```sql
-- Snowflake — cluster a wide table on hot filter columns
ALTER TABLE logs.auth CLUSTER BY (DATE(timestamp), user_id);

-- BigQuery — at create time
CREATE TABLE logs.auth (
    timestamp TIMESTAMP,
    user_id STRING,
    src_ip STRING
)
PARTITION BY DATE(timestamp)
CLUSTER BY user_id;
```

**Tuning:** clustering doesn't reduce billable bytes scanned in BigQuery the same way partitioning does, but it sharply reduces query time on filter-by-cluster-key queries.

---

### 50. Composed detection + enrichment

The shape of a real production query:

```sql
WITH bursts AS (
    SELECT src_ip, COUNT(*) AS failures, COUNT(DISTINCT user_id) AS users
    FROM `project.logs.auth`
    WHERE outcome = 'failure'
      AND timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)
    GROUP BY src_ip
    HAVING failures > 10 AND users > 5
),
enriched AS (
    SELECT
        b.*,
        g.country,
        g.city,
        ti.badness,
        ti.source AS ti_source
    FROM bursts b
    LEFT JOIN `project.lookups.geoip` g
      ON b.src_ip BETWEEN g.start_ip AND g.end_ip
    LEFT JOIN `project.lookups.threat_intel_ips` ti
      ON b.src_ip = ti.ip
)
SELECT
    *,
    failures + (users * 5) + COALESCE(badness, 0) AS risk_score
FROM enriched
ORDER BY risk_score DESC;
```

**Sample output:**
```
src_ip          failures  users  country  city    badness  ti_source  risk_score
185.220.101.34  47        12     Russia   Moscow  100      firehol    207
```

**Tuning:** save as a view or scheduled query, then expose its output as Pub/Sub events for SOAR.

---

## License

MIT. See [LICENSE](LICENSE).
