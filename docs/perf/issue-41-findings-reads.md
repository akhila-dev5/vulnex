# Findings and automation reads (issue #41)

`AutomationPackages()` (behind `GET /api/automation`, request creation and the worker's `jobs/next`) and
`GET /api/workflows` used to call `Repo.ListFindings(..., 1_000_000, 0)`: every finding was read, ranked with
window functions, sorted, turned into a dictionary, decorated, and then thrown away unless the automation account
held it. `DecorateFindings` also loaded every assignment (with all comments), triage record and dispute to decorate
one page of findings.

## What changed

| Read | Before | After |
|---|---|---|
| Automation list | all findings, decorated in memory, filtered in C# | `Repo.ListHeldFindings(me, automationEligible: true)`: only CVEs that have an assignment or triage row naming the automation account, found through `idx_findings_cve` |
| Workflows page | all findings | `Repo.ListHeldFindings(null, false)`: only CVEs that have any holder |
| Decorating findings | whole `assignments`, `assignment_comments`, `finding_triage`, `disputes` tables | `AssignmentsFor`, `TriageFor`, `DisputesFor`: only the keys of the findings being decorated (`unnest` of key arrays joined to the existing indexes) |
| Automation requests per package | whole `automation_requests` table | `AutomationRequestsFor`: only the listed packages, newest three per package plus a busy flag from a window |
| CVE page | whole `assignments` and `disputes` tables, one `GetTriage` per finding | the same keyed loaders |

Eligibility, ordering and response shapes are unchanged:

* The SQL is a **safe superset** of the rules (holder = assignment's assignee, else triage owner; `affected`; no PR;
  final verdict "Patch Available", which with no triage verdict means a fix link exists, i.e. `upstream_fix` or a
  non-empty reference list). The C# rules in `AutomationPackages` and `/api/workflows` still run on the returned rows,
  so the exact rule is still applied in one place.
* The per-CVE ranking window (`cve_rank`, `cve_new`, `cve_sev`) is computed over **all** findings of each selected
  CVE, so rows come back in exactly the order `ListFindings` produced, and the group's `package_version` (taken from the
  first row of a group) is unchanged. `ListFindings` and the new query share the same SQL fragments and row shaping.
* No schema change, **no new index**: the plans below use `idx_findings_cve`, `idx_triage_key` and
  `assignments_cve_id_package_name_key`, which already exist.

## Evidence

### EXPLAIN (ANALYZE, BUFFERS), PostgreSQL 16.15, 1,000,000 findings

Dataset: `scripts/perf/seed_findings_bench.sql` (12,500 assignments, 20,000 triage rows, 1,000 disputes, 2,000
automation requests, 500 rescores). Default `work_mem` (4 MB), `shared_buffers` 128 MB, parallel workers off. Warm
runs; the first run after a restart is slower for both. Raw plans are in `docs/perf/issue-41/`.

| Query | Rows returned | Execution time | Notes |
|---|---|---|---|
| Before: `ListFindings`, no filter, limit 1,000,000 | 1,000,000 | 13.5 to 14.1 s (3 runs) | ~1.0M buffers touched, sorts spill to temp files (257k temp blocks) |
| After: automation list (`ListHeldFindings`) | 2,563 | 103 to 162 ms (4 warm runs) | `idx_findings_cve` index scan, 2,563 CVEs; first plan with `IN (subquery)` chose a sequential scan at ~0.5 s, so the query uses `= ANY(ARRAY(subquery))` |
| After: Workflows page | 16,689 | 0.39 to 0.48 s | the synthetic data has many held findings; still bounded by human-entered state |
| After: keyed loaders, 100-finding page | 0 to a few rows each | under 2 ms each | `Index Scan` on the existing unique indexes |

The restriction was checked to be lossless: the same predicates with no CVE restriction (no windows or sort) return
the identical 2,563 finding ids.

### .NET measurements (CI, `QueryEfficiencyTests`, 60,000 generated findings, same PostgreSQL)

Counted through a wrapper around the real connection (statements sent, rows read back) and
`GC.GetAllocatedBytesForCurrentThread()`; "before" is the original algorithm kept in the test as an oracle.

| Operation | Statements | Rows read | Allocated | Time |
|---|---|---|---|---|
| Automation list | 7 to 6 | 65,907 to 2,831 | 329.6 MB to 9.3 MB | 1,695 ms to 98 ms |
| Workflows rows | 6 to 5 | 64,707 to 6,115 | 338.8 MB to 30.7 MB | 1,755 ms to 132 ms |
| Decorating a 100-finding page | 6 to 5 | 4,800 to 116 | 6.7 MB to 0.6 MB | 22 ms to 7 ms |

Row counts at 60,000 findings, so the gap grows with the table. The tests assert that results are byte-for-byte
identical, that rows read and allocations drop by wide margins, and that statements stay at or below 8; timings are
logged, not asserted.

## Endpoints reviewed

* `GET /api/findings` without `patch_state`: one page query; decoration now keyed (above).
* `GET /api/findings?patch_state=...`: **left as is.** It still reads every finding because "patch available" comes
  from a regular expression over reference URLs plus triage overrides, evaluated in C#. Pushing that down means
  duplicating the rule in SQL; not done here.
* `GET /api/cves/{cve}`: the whole-table assignment and dispute reads are fixed. The per-finding `GetPackage` calls
  (several statements each, for the few findings of one CVE) were not measured as a problem and are unchanged.
* `GET /api/assignments`: lists every assignment by design; unchanged.

`Repo.TriageIndex`, `DisputeIndex` and `ListAutomationRequests` are no longer used by the API; the tests keep using
them as the original behaviour.

## Reproduce

```
createdb vx_bench
DATABASE_URL=postgresql://.../vx_bench python -c "import sys; sys.path.insert(0,'backend'); from vulnex import db; db.init_db(db.connect())"
psql vx_bench -v findings=1000000 -f scripts/perf/seed_findings_bench.sql
```

then `EXPLAIN (ANALYZE, BUFFERS)` the queries in `docs/perf/issue-41/`.
