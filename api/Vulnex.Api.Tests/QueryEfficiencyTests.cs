using Row = System.Collections.Generic.Dictionary<string, object?>;
using System.Data.Common;
using System.Diagnostics;
using System.Text.Json.Nodes;
using Microsoft.Extensions.DependencyInjection;
using Xunit;
using Xunit.Abstractions;

namespace Vulnex.Api.Tests;

/// <summary>
/// Issue #41: the automation list, the Workflows page and the decoration of a page of findings used to read
/// every finding (up to a million rows) and every assignment, triage record and dispute, then filter in memory.
/// These tests rebuild the original algorithm as an oracle, run both against the same PostgreSQL data, and check
/// that the answers are identical while the database is asked for far fewer rows. The numbers are written with a
/// "[perf]" prefix so the CI log keeps them.
/// </summary>
[Collection("database")]
[Trait("Suite", "Workflow")]
public class QueryEfficiencyTests : IDisposable
{
    const int Findings = 60_000;          // 15,000 CVEs x 4 package specs, so ~1/17 of a production-sized table
    const string CvePrefix = "CVE-2099-";
    static readonly string Auto = Cfg.AutomationEmail;
    const string Dev1 = "dev1.vulnex@gmail.com";
    const string Dev2 = "dev2.vulnex@gmail.com";

    readonly ApiFactory _f;
    readonly ITestOutputHelper _out;
    int _crafted;

    public QueryEfficiencyTests(ApiFactory factory, ITestOutputHelper output)
    {
        _f = factory;
        _out = output;
        _f.ResetTriage();
        Seed();
    }

    public void Dispose()
    {
        using var conn = Open();
        foreach (var table in new[] { "assignments", "finding_triage", "disputes", "cve_rescores" })
            Sql.Exec(conn, $"DELETE FROM {table} WHERE cve_id LIKE '{CvePrefix}%'");
        Sql.Exec(conn, "DELETE FROM automation_requests WHERE package_name LIKE 'benchpkg%' OR package_name LIKE 'craft%'");
        Sql.Exec(conn, $"DELETE FROM findings WHERE cve_id LIKE '{CvePrefix}%'");
        _f.ResetTriage();
    }

    DbConnection Open() => _f.Services.GetRequiredService<IDbFactory>().Open();

    // -- data ----------------------------------------------------------------------
    void Seed()
    {
        var cves = Findings / 4;
        const int specs = 500;
        using var conn = Open();
        Sql.Exec(conn, $@"
            INSERT INTO findings (scan_id, cve_id, package_name, package_version, branch, spec_path, status, severity,
                                  cvss_score, confidence, description, fixed_version, source, refs, upstream_fix, first_seen)
            SELECT (SELECT max(id) FROM scans), '{CvePrefix}' || lpad(cve_idx::text, 6, '0'),
                   'benchpkg' || lpad((spec_idx / 2)::text, 4, '0'), '1.0.' || (spec_idx % 5),
                   CASE WHEN spec_idx % 2 = 0 THEN '3.0' ELSE '4.0' END,
                   'SPECS/benchpkg' || lpad((spec_idx / 2)::text, 4, '0') || '/benchpkg' || lpad((spec_idx / 2)::text, 4, '0') || '.spec',
                   CASE WHEN i % 20 < 12 THEN 'affected' WHEN i % 20 < 17 THEN 'patched' WHEN i % 20 < 19 THEN 'unconfirmed' ELSE 'false_positive' END,
                   CASE WHEN i % 100 < 5 THEN 'critical' WHEN i % 100 < 25 THEN 'high' WHEN i % 100 < 70 THEN 'medium' ELSE 'low' END,
                   ((i % 100) / 10.0), ((i % 97) / 97.0), 'Synthetic benchmark finding', '2.' || (i % 9), 'nvd',
                   CASE WHEN i % 10 = 0 THEN '[]'
                        ELSE '[{{""url"":""https://example.org/advisory/' || i || '""}},{{""url"":""https://github.com/o/r/commit/' || md5(i::text) || '""}}]' END,
                   CASE WHEN i % 5 < 2 THEN 'https://github.com/o/r/commit/' || md5((i + 1)::text) ELSE '' END,
                   '2026-10-' || lpad((1 + i % 28)::text, 2, '0')
            FROM (SELECT i, i % {cves} AS cve_idx, ((i % {cves}) * 13 + (i / {cves}) * 1237) % {specs} AS spec_idx
                  FROM generate_series(0, {Findings - 1}) AS g(i)) s");
        // human-entered state is a small fraction of the findings, like production
        Sql.Exec(conn, $@"
            INSERT INTO assignments (cve_id, package_name, target_repo, status, notes, assignee_email, created_at, updated_at)
            SELECT cve_id, package_name, 'bench', 'queued', '',
                   CASE (id / 40) % 8 WHEN 0 THEN '{Auto}' WHEN 1 THEN '{Dev1}' WHEN 2 THEN '{Dev2}' ELSE '' END,
                   '2026-11-02T00:00:00+00:00', '2026-11-02T00:00:00+00:00'
            FROM (SELECT DISTINCT ON (cve_id, package_name) id, cve_id, package_name FROM findings
                  WHERE cve_id LIKE '{CvePrefix}%' AND id % 40 = 5 AND status = 'affected' ORDER BY cve_id, package_name, id) a");
        Sql.Exec(conn, "INSERT INTO assignment_comments (assignment_id, author, body, created_at) " +
                       "SELECT id, 'admin', 'synthetic', '2026-11-03T00:00:00+00:00' FROM assignments WHERE cve_id LIKE 'CVE-2099-%' AND id % 3 = 0");
        Sql.Exec(conn, $@"
            INSERT INTO finding_triage (cve_id, branch, spec_path, package_name, triage_status, resolution_status, final_verdict,
                                        github_pr_number, owner, updated_at)
            SELECT cve_id, branch, spec_path, package_name, 'open', '',
                   CASE WHEN id % 10 < 5 THEN 'Patch Available' WHEN id % 10 < 6 THEN 'No Patch Found' ELSE '' END,
                   CASE WHEN id % 20 = 3 THEN '123' ELSE '' END,
                   CASE WHEN id % 5 = 3 THEN '{Auto}' WHEN id % 5 = 4 THEN '{Dev1}' ELSE '' END,
                   '2026-11-04T00:00:00+00:00'
            FROM findings WHERE cve_id LIKE '{CvePrefix}%' AND id % 25 = 3");
        Sql.Exec(conn, $@"
            INSERT INTO disputes (cve_id, branch, spec_path, package_name, reason, status, requested_by, requested_at)
            SELECT cve_id, branch, spec_path, package_name, 'synthetic',
                   CASE id % 3 WHEN 0 THEN 'pending' WHEN 1 THEN 'approved' ELSE 'rejected' END, '{Dev1}', '2026-11-05T00:00:00+00:00'
            FROM findings WHERE cve_id LIKE '{CvePrefix}%' AND id % 200 = 7");
        Sql.Exec(conn, $@"
            INSERT INTO automation_requests (package_name, branch, spec_path, cve_ids, mode, status, requested_by, requested_at)
            SELECT package_name, branch, spec_path, '[""' || cve_id || '""]', 'new_pr',
                   CASE WHEN id % 400 = 11 THEN 'queued' WHEN id % 400 = 211 THEN 'running' ELSE 'done' END, '{Dev1}', '2026-11-06T00:00:00+00:00'
            FROM findings WHERE cve_id LIKE '{CvePrefix}%' AND id % 100 IN (11, 61)");
        Sql.Exec(conn, $@"
            INSERT INTO cve_rescores (cve_id, severity, cvss_score, reason, rescored_by, rescored_at, original_severity, original_cvss_score)
            SELECT DISTINCT ON (cve_id) cve_id, 'critical', 9.1, 'synthetic', 'admin', '2026-11-07T00:00:00+00:00', severity, cvss_score
            FROM findings WHERE cve_id LIKE '{CvePrefix}%' AND id % 150 = 1 ORDER BY cve_id, id");
        Sql.Exec(conn, "ANALYZE findings");
        Sql.Exec(conn, "ANALYZE finding_triage");
        Sql.Exec(conn, "ANALYZE assignments");
    }

    /// <summary>One crafted finding for an eligibility edge case. Returns its spec path.</summary>
    string Craft(string name, string status = "affected", string upstreamFix = "", string refs = "[]",
        string? assignee = null, string? owner = null, string verdict = "", string pr = "")
    {
        var cve = $"{CvePrefix}9{++_crafted:D5}";
        var spec = $"SPECS/{name}/{name}.spec";
        using var conn = Open();
        Sql.Exec(conn,
            "INSERT INTO findings (cve_id, package_name, package_version, branch, spec_path, status, severity, confidence, refs, upstream_fix, first_seen) " +
            "VALUES (@c, @p, '1.0', '3.0', @s, @st, 'high', 0.9, @r, @u, '2026-11-01')",
            ("c", cve), ("p", name), ("s", spec), ("st", status), ("r", refs), ("u", upstreamFix));
        if (assignee is not null)
            Sql.Exec(conn, "INSERT INTO assignments (cve_id, package_name, target_repo, status, notes, assignee_email, created_at, updated_at) " +
                           "VALUES (@c, @p, 'bench', 'queued', '', @a, '2026-11-02', '2026-11-02')", ("c", cve), ("p", name), ("a", assignee));
        if (owner is not null || verdict.Length > 0 || pr.Length > 0)
            Sql.Exec(conn, "INSERT INTO finding_triage (cve_id, branch, spec_path, package_name, final_verdict, github_pr_number, owner, updated_at) " +
                           "VALUES (@c, '3.0', @s, @p, @v, @pr, @o, '2026-11-04')",
                ("c", cve), ("s", spec), ("p", name), ("v", verdict), ("pr", pr), ("o", owner ?? ""));
        return name;
    }

    // -- the original algorithms, kept here as the oracle --------------------------------
    static void LegacyDecorate(DbConnection conn, List<Row> findings)
    {
        var assignments = new Dictionary<(string, string), Row>();
        foreach (var item in Repo.ListAssignments(conn)) assignments[(item.Str("cve_id"), item.Str("package_name"))] = item;
        var records = Repo.TriageIndex(conn);
        var disputes = Repo.DisputeIndex(conn);
        foreach (var finding in findings)
        {
            var key = FindingKey.Of(finding);
            finding["triage"] = records.GetValueOrDefault(key);
            finding["assignment"] = assignments.GetValueOrDefault((finding.Str("cve_id"), finding.Str("package_name")));
            finding["dispute"] = disputes.GetValueOrDefault(key);
            Triage.DecorateFinding(finding, null, null, includeLinks: false, includeDeep: false);
            finding.Remove("raw_sources");
        }
    }

    static List<Row> LegacyAutomationPackages(DbConnection conn)
    {
        var me = Cfg.AutomationEmail.Trim().ToLowerInvariant();
        var (rows, _) = Repo.ListFindings(conn, new Repo.FindingFilter(), 1_000_000, 0);
        LegacyDecorate(conn, rows);
        var groups = new Dictionary<(string, string, string), Row>();
        foreach (var row in rows)
        {
            var assigned = (row.Sub("assignment")?.Str("assignee_email") ?? "").Trim().ToLowerInvariant();
            var claimed = (row.Sub("triage")?.Str("owner") ?? "").Trim().ToLowerInvariant();
            var owner = assigned.Length > 0 ? assigned : claimed;
            if (owner != me || row.Str("status") != "affected") continue;
            if ((row.Sub("patch_availability")?.Str("final_verdict") ?? "") != "Patch Available") continue;
            if ((row.Sub("triage")?.Str("github_pr_number") ?? "").Trim().Length > 0) continue;
            var key = (row.Str("package_name"), row.Str("branch"), row.Str("spec_path"));
            if (!groups.TryGetValue(key, out var group))
                groups[key] = group = new Row
                {
                    ["package_name"] = key.Item1, ["package_version"] = row.Get("package_version"),
                    ["branch"] = key.Item2, ["spec_path"] = key.Item3,
                    ["items"] = new List<Row>(), ["requests"] = new List<Row>(),
                };
            ((List<Row>)group["items"]!).Add(row);
        }
        var requests = Repo.ListAutomationRequests(conn);
        foreach (var group in groups.Values)
        {
            var items = (List<Row>)group["items"]!;
            items.Sort((a, b) => string.CompareOrdinal(a.Str("cve_id"), b.Str("cve_id")));
            var k = (group.Str("package_name"), group.Str("branch"), group.Str("spec_path"));
            bool Same(Row r) => (r.Str("package_name"), r.Str("branch"), r.Str("spec_path")) == k;
            group["busy"] = requests.Any(r => (r.Str("status") is "queued" or "running") && Same(r));
            group["requests"] = requests.Where(Same).Take(3).ToList();
        }
        return groups.Values
            .OrderBy(g => g.Str("package_name").ToLowerInvariant(), StringComparer.Ordinal)
            .ThenBy(g => g.Str("branch"), StringComparer.Ordinal)
            .ToList();
    }

    static List<Row> LegacyWorkflowRows(DbConnection conn)
    {
        var (rows, _) = Repo.ListFindings(conn, new Repo.FindingFilter(), 1_000_000, 0);
        LegacyDecorate(conn, rows);
        return rows;
    }

    static List<Row> WorkflowRows(DbConnection conn)
    {
        var rows = Repo.ListHeldFindings(conn, holder: null, automationEligible: false);
        Endpoints.DecorateFindings(conn, rows, slim: true);
        return rows;
    }

    /// <summary>The Workflows page's grouping, applied to either set of rows.</summary>
    static string WorkflowGroups(List<Row> rows)
    {
        var groups = new SortedDictionary<string, List<Row>>(StringComparer.Ordinal);
        foreach (var row in rows)
        {
            var assigned = (row.Sub("assignment")?.Str("assignee_email") ?? "").Trim().ToLowerInvariant();
            var claimed = (row.Sub("triage")?.Str("owner") ?? "").Trim().ToLowerInvariant();
            var owner = assigned.Length > 0 ? assigned : claimed;
            if (owner.Length == 0) continue;
            row["held_via"] = assigned.Length > 0 ? "assigned" : "claimed";
            if (!groups.TryGetValue(owner, out var list)) groups[owner] = list = new List<Row>();
            list.Add(row);
        }
        return Json.Dumps(groups.Select(g => new Row { ["owner"] = g.Key, ["items"] = g.Value }).ToList());
    }

    // -- measuring ------------------------------------------------------------------------
    sealed record Measure(string Json, int Statements, long RowsRead, long AllocatedBytes, double Millis, int Count);

    Measure Run(Func<DbConnection, object> work)
    {
        using (var warm = Open()) work(warm);          // JIT and plan caches out of the way
        using var inner = Open();
        using var conn = new CountingConnection(inner);
        GC.Collect();
        var before = GC.GetAllocatedBytesForCurrentThread();
        var watch = Stopwatch.StartNew();
        var result = work(conn);
        watch.Stop();
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;
        var json = Json.Dumps(result);
        return new Measure(json, conn.Statements, conn.RowsRead, allocated, watch.Elapsed.TotalMilliseconds,
            result is System.Collections.ICollection c ? c.Count : -1);
    }

    void Report(string what, Measure legacy, Measure fast)
    {
        var line = $"[perf] {what}: results={fast.Count} | statements {legacy.Statements} -> {fast.Statements} | " +
                   $"rows read {legacy.RowsRead:N0} -> {fast.RowsRead:N0} | " +
                   $"allocated {legacy.AllocatedBytes / 1048576.0:F1} MB -> {fast.AllocatedBytes / 1048576.0:F1} MB | " +
                   $"time {legacy.Millis:F0} ms -> {fast.Millis:F0} ms";
        _out.WriteLine(line);
        Console.WriteLine(line);
    }

    // -- tests ------------------------------------------------------------------------------
    [Fact]
    public void Automation_list_is_identical_to_the_original_full_scan_but_reads_far_fewer_rows()
    {
        var legacy = Run(LegacyAutomationPackages);
        var fast = Run(c => Endpoints.AutomationPackages(c));
        Report("automation list", legacy, fast);

        Assert.True(fast.Count > 0, "the dataset must contain eligible findings");
        Assert.Equal(legacy.Json, fast.Json);
        Assert.True(fast.RowsRead * 10 < legacy.RowsRead, $"read {fast.RowsRead} rows against {legacy.RowsRead}");
        Assert.True(fast.Statements <= 8, $"{fast.Statements} statements");
        Assert.True(fast.AllocatedBytes * 3 < legacy.AllocatedBytes, $"{fast.AllocatedBytes} bytes against {legacy.AllocatedBytes}");
    }

    [Fact]
    public void Workflows_rows_and_grouping_are_identical_to_the_original_full_scan()
    {
        var legacy = Run(c => WorkflowGroupsOf(LegacyWorkflowRows(c)));
        var fast = Run(c => WorkflowGroupsOf(WorkflowRows(c)));
        Report("workflows page", legacy, fast);

        Assert.Equal(legacy.Json, fast.Json);
        Assert.True(fast.RowsRead * 4 < legacy.RowsRead, $"read {fast.RowsRead} rows against {legacy.RowsRead}");
        Assert.True(fast.Statements <= 8, $"{fast.Statements} statements");
    }

    static string WorkflowGroupsOf(List<Row> rows) => WorkflowGroups(rows);

    [Fact]
    public void Decorating_a_page_of_findings_reads_only_that_pages_state()
    {
        List<Row> Page(DbConnection c)
        {
            var (rows, _) = Repo.ListFindings(c, new Repo.FindingFilter { Package = "benchpkg0007" }, 100, 0);
            return rows;
        }
        var legacy = Run(c => { var rows = Page(c); LegacyDecorate(c, rows); return rows; });
        var fast = Run(c => { var rows = Page(c); Endpoints.DecorateFindings(c, rows, slim: true); return rows; });
        Report("findings page decoration", legacy, fast);

        Assert.True(fast.Count > 0);
        Assert.Equal(legacy.Json, fast.Json);
        Assert.True(fast.Statements <= legacy.Statements);
        Assert.True(fast.RowsRead < legacy.RowsRead, $"read {fast.RowsRead} rows against {legacy.RowsRead}");
    }

    [Fact]
    public void Eligibility_edge_cases_match_the_original_rules()
    {
        // eligible: held by the automation account, open, no PR, a fix link by one route or another
        var eligible = new[]
        {
            Craft("craftassigned", upstreamFix: "https://github.com/o/r/commit/aaa", assignee: Auto),
            Craft("craftmixedcase", upstreamFix: "https://github.com/o/r/commit/bbb", assignee: "  " + Auto.ToUpperInvariant() + " "),
            Craft("craftclaimed", upstreamFix: "https://github.com/o/r/commit/ccc", owner: Auto),
            Craft("craftoverride", owner: Auto, verdict: "Patch Available"),   // no fix link, but the triage verdict says so
            Craft("craftrefsonly", refs: "[{\"url\":\"https://github.com/o/r/pull/9\"}]", owner: Auto),
            Craft("craftblankassignee", upstreamFix: "https://github.com/o/r/commit/ddd", assignee: "", owner: Auto),
        };
        // not eligible, each for one reason
        var excluded = new[]
        {
            Craft("craftpatched", status: "patched", upstreamFix: "https://github.com/o/r/commit/eee", owner: Auto),
            Craft("craftdevassigned", upstreamFix: "https://github.com/o/r/commit/fff", assignee: Dev1, owner: Auto), // assignee wins
            Craft("craftotherowner", upstreamFix: "https://github.com/o/r/commit/ggg", owner: Dev1),
            Craft("craftnopatch", owner: Auto),                                                                       // nothing to apply
            Craft("craftwaived", upstreamFix: "https://github.com/o/r/commit/hhh", owner: Auto, verdict: "No Patch Found"),
            Craft("craftwithpr", upstreamFix: "https://github.com/o/r/commit/iii", owner: Auto, pr: "77"),
            Craft("craftunowned", upstreamFix: "https://github.com/o/r/commit/jjj"),
            Craft("craftplainrefs", refs: "[{\"url\":\"https://example.org/advisory\"}]", owner: Auto),               // reference is not a patch link
        };

        var fast = Run(c => Endpoints.AutomationPackages(c));
        var legacy = Run(LegacyAutomationPackages);
        Assert.Equal(legacy.Json, fast.Json);

        var names = JsonNode.Parse(fast.Json)!.AsArray().Select(g => g!["package_name"]!.GetValue<string>()).ToHashSet();
        foreach (var name in eligible) Assert.Contains(name, names);
        foreach (var name in excluded) Assert.DoesNotContain(name, names);
    }

    [Fact]
    public void Requests_are_reported_busy_and_limited_to_the_three_newest_per_package()
    {
        Craft("craftqueued", upstreamFix: "https://github.com/o/r/commit/kkk", owner: Auto);
        using (var conn = Open())
            for (var i = 0; i < 5; i++)
                Sql.Exec(conn,
                    "INSERT INTO automation_requests (package_name, branch, spec_path, cve_ids, mode, status, requested_by, requested_at) " +
                    "VALUES ('craftqueued', '3.0', 'SPECS/craftqueued/craftqueued.spec', '[]', 'new_pr', @s, 'x', '2026-11-08')",
                    ("s", i == 0 ? "queued" : "done"));
        var packages = Run(c => Endpoints.AutomationPackages(c));
        var group = JsonNode.Parse(packages.Json)!.AsArray().First(g => g!["package_name"]!.GetValue<string>() == "craftqueued")!;
        Assert.True(group["busy"]!.GetValue<bool>());
        var requests = group["requests"]!.AsArray();
        Assert.Equal(3, requests.Count);
        Assert.True(requests[0]!["id"]!.GetValue<long>() > requests[2]!["id"]!.GetValue<long>(), "newest first");
        Assert.Equal(Run(LegacyAutomationPackages).Json, packages.Json);
    }
}
