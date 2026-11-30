-- Representative dataset for the findings / automation query benchmarks (issue #41).
--
--   createdb vx_bench && DATABASE_URL=postgresql://.../vx_bench python backend (db.init_db) creates the schema, then
--   psql vx_bench -v findings=1000000 -f scripts/perf/seed_findings_bench.sql
--
-- Shape (deterministic, no random()): :findings findings over 5,000 package specs (2,500 packages x branches 3.0/4.0),
-- about 4 specs per CVE; 60% affected / 25% patched / 10% unconfirmed / 5% false_positive; ~1 KB of text per row.
-- Human-entered state is a small fraction of that, like production:
--   assignments  ~1 per 80 findings   (1 in 8 held by the automation account)
--   triage       ~1 per 50 findings   (1 in 5 claimed by the automation account, ~half with "Patch Available")
--   disputes ~1,000, automation requests ~2,000, rescores ~500.
\set ON_ERROR_STOP on
\if :{?findings} \else \set findings 1000000 \endif

TRUNCATE scans, packages, patches, findings, assignments, assignment_comments, finding_triage,
         finding_comments, disputes, cve_rescores, automation_requests, cve_cache RESTART IDENTITY;

INSERT INTO scans (started_at, status) VALUES ('2026-11-01T00:00:00+00:00', 'success');

INSERT INTO findings (scan_id, cve_id, package_name, package_version, branch, spec_path, status, severity,
                      cvss_score, confidence, description, fixed_version, advisory_id, source, refs,
                      upstream_fix, patch_name, patch_status, fixed_in, fixed_in_basis, fix_source,
                      affected_files, corroborating_sources, evidence, raw_sources, first_seen)
SELECT 1,
       'CVE-2024-' || lpad(cve_idx::text, 6, '0'),
       'pkg' || lpad((spec_idx / 2)::text, 4, '0'),
       '1.' || (spec_idx % 17) || '.' || (spec_idx % 5),
       CASE WHEN spec_idx % 2 = 0 THEN '3.0' ELSE '4.0' END,
       'SPECS/pkg' || lpad((spec_idx / 2)::text, 4, '0') || '/pkg' || lpad((spec_idx / 2)::text, 4, '0') || '.spec',
       CASE WHEN i % 20 < 12 THEN 'affected' WHEN i % 20 < 17 THEN 'patched' WHEN i % 20 < 19 THEN 'unconfirmed' ELSE 'false_positive' END,
       CASE WHEN i % 100 < 5 THEN 'critical' WHEN i % 100 < 25 THEN 'high' WHEN i % 100 < 70 THEN 'medium' WHEN i % 100 < 95 THEN 'low' ELSE 'none' END,
       ((i % 100) / 10.0), ((i % 97) / 97.0),
       'Synthetic description for benchmarking: ' || repeat('lorem ipsum dolor sit amet ', 8),
       '2.' || (i % 9), 'GHSA-' || lpad((i % 99999)::text, 5, '0'), 'nvd',
       CASE WHEN i % 10 = 0 THEN '[]'
            ELSE '[{"url":"https://example.org/advisory/' || i || '"},{"url":"https://github.com/o/r/commit/' || md5(i::text) || '"},{"url":"https://example.org/x/' || i || '"}]' END,
       CASE WHEN i % 5 < 2 THEN 'https://github.com/o/r/commit/' || md5((i + 1)::text) ELSE '' END,
       'CVE-fix-' || i || '.patch', 'patched', '', '', '',
       '["src/a.c","src/b.c"]', '[]', '[{"note":"synthetic"}]', '[]',
       '2026-10-' || lpad((1 + i % 28)::text, 2, '0')
FROM (SELECT i, (i % 250000) AS cve_idx, ((i % 250000) * 13 + (i / 250000) * 1237) % 5000 AS spec_idx
      FROM generate_series(0, :findings - 1) AS g(i)) s;

INSERT INTO packages (scan_id, branch, name, version, release, spec_path, is_primary)
SELECT DISTINCT 1, branch, package_name, package_version, '2', spec_path, 1
FROM findings;

-- assignments: one per (cve, package) for every 80th affected finding; 1 in 8 held by the automation account
INSERT INTO assignments (cve_id, package_name, target_repo, status, notes, assignee_email, created_at, updated_at)
SELECT cve_id, package_name, 'akhila-dev5/azurelinux-test', 'queued', '',
       CASE (id / 80) % 8 WHEN 0 THEN 'vulnexsecurityautomation@gmail.com'
                          WHEN 1 THEN 'dev1.vulnex@gmail.com'
                          WHEN 2 THEN 'dev2.vulnex@gmail.com'
                          ELSE '' END,
       '2026-11-02T00:00:00+00:00', '2026-11-02T00:00:00+00:00'
FROM (SELECT DISTINCT ON (cve_id, package_name) id, cve_id, package_name
      FROM findings WHERE (id - 1) % 80 = 5 AND status = 'affected' ORDER BY cve_id, package_name, id) a;

INSERT INTO assignment_comments (assignment_id, author, body, created_at)
SELECT id, 'admin', 'synthetic comment', '2026-11-03T00:00:00+00:00' FROM assignments WHERE id % 5 = 0;

-- triage: one per 50th finding; 1 in 5 claimed by the automation account
INSERT INTO finding_triage (cve_id, branch, spec_path, package_name, triage_status, resolution_status, final_verdict,
                            github_pr_number, owner, updated_at)
SELECT cve_id, branch, spec_path, package_name, 'open', '',
       CASE WHEN id % 500 < 250 THEN 'Patch Available' WHEN id % 500 < 300 THEN 'No Patch Found' ELSE '' END,
       CASE WHEN id % 1000 = 3 THEN '123' ELSE '' END,
       CASE WHEN id % 250 = 3 THEN 'vulnexsecurityautomation@gmail.com'
            WHEN id % 100 = 3 THEN 'dev1.vulnex@gmail.com'
            ELSE '' END,
       '2026-11-04T00:00:00+00:00'
FROM findings WHERE id % 50 = 3;

INSERT INTO disputes (cve_id, branch, spec_path, package_name, reason, status, requested_by, requested_at)
SELECT cve_id, branch, spec_path, package_name, 'synthetic',
       CASE WHEN id % 3 = 0 THEN 'pending' WHEN id % 3 = 1 THEN 'approved' ELSE 'rejected' END,
       'dev1.vulnex@gmail.com', '2026-11-05T00:00:00+00:00'
FROM findings WHERE id % 1000 = 7;

INSERT INTO automation_requests (package_name, branch, spec_path, cve_ids, mode, status, requested_by, requested_at)
SELECT package_name, branch, spec_path, '["' || cve_id || '"]', 'new_pr',
       CASE WHEN id % 400 = 11 THEN 'queued' WHEN id % 400 = 211 THEN 'running' ELSE 'done' END,
       'dev1.vulnex@gmail.com', '2026-11-06T00:00:00+00:00'
FROM findings WHERE id % 2000 IN (11, 211, 411, 611);

INSERT INTO cve_rescores (cve_id, severity, cvss_score, reason, rescored_by, rescored_at, original_severity, original_cvss_score)
SELECT DISTINCT ON (cve_id) cve_id, 'critical', 9.1, 'synthetic', 'admin', '2026-11-07T00:00:00+00:00', severity, cvss_score
FROM findings WHERE id % 500 = 1 ORDER BY cve_id, id;

ANALYZE;
SELECT 'findings' AS t, count(*) FROM findings UNION ALL SELECT 'assignments', count(*) FROM assignments
UNION ALL SELECT 'triage', count(*) FROM finding_triage UNION ALL SELECT 'disputes', count(*) FROM disputes
UNION ALL SELECT 'automation_requests', count(*) FROM automation_requests UNION ALL SELECT 'rescores', count(*) FROM cve_rescores;
