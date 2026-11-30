using System.Data.Common;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

namespace Vulnex.Api.Tests;

/// <summary>
/// Issue #40: claim, release and dispute decisions change several rows (triage owner, assignment, comment,
/// dispute status). These tests run against the real PostgreSQL database and check that those changes
/// commit together, roll back together when a write in the middle fails, and cannot interleave.
/// A failure is injected with a temporary database trigger that raises an error on one specific write,
/// so the application code under test is exactly the production code.
/// </summary>
[Collection("database")]
[Trait("Suite", "Workflow")]
public class TransactionTests
{
    const string FindingCve = "CVE-2024-0002";
    const string Branch = "3.0";
    const string Spec = "SPECS/beta/beta.spec";
    static readonly object Finding = new { cve_id = FindingCve, branch = Branch, spec_path = Spec };

    readonly ApiFactory _f;
    readonly HttpClient _c;
    string _admin = "";
    string _dev = "";
    string _other = "";
    // Someone on the assignment list who is not one of the two acting developers.
    const string Previous = "dev1.vulnex@gmail.com";
    const string Handover = "dev2.vulnex@gmail.com";

    public TransactionTests(ApiFactory factory)
    {
        _f = factory;
        _c = _f.CreateClient();
        Reset();
    }

    // ResetTriage also forgets every session, so sign in again afterwards.
    void Reset()
    {
        _f.ResetTriage();
        _admin = _f.AdminToken();
        _dev = _f.Token(Who.Dev, Cfg.RoleDeveloper);
        _other = _f.Token(Who.Other, Cfg.RoleDeveloper);
    }

    // -- helpers ---------------------------------------------------------------
    Task<Reply> Post(string path, object? extra, string? token)
    {
        var body = new Dictionary<string, object?> { ["cve_id"] = FindingCve, ["branch"] = Branch, ["spec_path"] = Spec };
        if (extra is not null)
            foreach (var p in extra.GetType().GetProperties()) body[p.Name] = p.GetValue(extra);
        return _c.Post(path, body, token);
    }

    DbConnection Open() => _f.Services.GetRequiredService<IDbFactory>().Open();

    string TriageOwner()
    {
        using var conn = Open();
        return Repo.GetTriage(conn, FindingCve, Branch, Spec)?.Str("owner") ?? "";
    }

    string Assignee()
    {
        using var conn = Open();
        return Sql.One(conn, "SELECT assignee_email FROM assignments WHERE cve_id = @c AND package_name = 'beta'", ("c", FindingCve))
            ?.Str("assignee_email") ?? "";
    }

    List<string> CommentKinds()
    {
        using var conn = Open();
        return Repo.FindingComments(conn, FindingCve, Branch, Spec).Select(r => r.Str("kind")).ToList();
    }

    long Count(string table)
    {
        using var conn = Open();
        return Sql.Count(conn, $"SELECT COUNT(*) FROM {table}");
    }

    string DisputeStatus(long id)
    {
        using var conn = Open();
        return Repo.GetDispute(conn, id)?.Str("status") ?? "";
    }

    string TriageStatus()
    {
        using var conn = Open();
        return Repo.GetTriage(conn, FindingCve, Branch, Spec)?.Str("triage_status") ?? "";
    }

    Task AssignTo(string email) =>
        _c.Post("/api/assignments", new { cve_id = FindingCve, package_name = "beta", assignee_email = email }, _admin);

    /// <summary>Makes one kind of write fail (inside the database) until disposed.</summary>
    sealed class Fault : IDisposable
    {
        readonly Func<DbConnection> _open;
        readonly string _table;

        public Fault(Func<DbConnection> open, string table, string timing, string condition)
        {
            _open = open;
            _table = table;
            using var conn = open();
            Sql.Exec(conn,
                "CREATE OR REPLACE FUNCTION vulnex_test_fault() RETURNS trigger LANGUAGE plpgsql AS " +
                "$$ BEGIN RAISE EXCEPTION 'injected failure' USING ERRCODE = 'XX000'; END $$");
            Sql.Exec(conn,
                $"CREATE TRIGGER vulnex_test_fault {timing} ON {table} FOR EACH ROW WHEN ({condition}) " +
                "EXECUTE FUNCTION vulnex_test_fault()");
        }

        public void Dispose()
        {
            using var conn = _open();
            Sql.Exec(conn, $"DROP TRIGGER IF EXISTS vulnex_test_fault ON {_table}");
        }
    }

    Fault FailCommentInsert(string kind) =>
        new(Open, "finding_comments", "BEFORE INSERT", $"NEW.kind = '{kind}'");

    // -- atomic commit -----------------------------------------------------------
    [Fact]
    public async Task Reclaim_commits_triage_owner_assignment_and_comment_together()
    {
        await AssignTo(Previous);
        var done = await Post("/api/triage/claim", null, _dev);
        Assert.Equal(200, done.Code);
        Assert.Equal(Who.Dev, TriageOwner());
        Assert.Equal(Who.Dev, Assignee());
        Assert.Equal(new[] { "reclaim" }, CommentKinds());
    }

    [Fact]
    public async Task Release_commits_triage_owner_assignment_and_comment_together()
    {
        await AssignTo(""); // an assignment row with no assignee, so the claim sets both owner and assignee
        await Post("/api/triage/claim", null, _dev);
        var done = await Post("/api/triage/release", new { assign_to = Handover }, _dev);
        Assert.Equal(200, done.Code);
        Assert.Equal(Handover, TriageOwner());
        Assert.Equal(Handover, Assignee());
        Assert.Equal(new[] { "release" }, CommentKinds());
    }

    [Fact]
    public async Task Approving_a_dispute_commits_status_triage_and_comment_together()
    {
        var id = (await Post("/api/triage/dispute", new { reason = "Backported already" }, _dev)).At("dispute.id")!.GetValue<long>();
        Assert.Equal("pending", DisputeStatus(id));
        var done = await _c.Post($"/api/disputes/{id}/approve", new { note = "ok" }, _admin);
        Assert.Equal(200, done.Code);
        Assert.Equal("approved", DisputeStatus(id));
        Assert.Equal("disputed", TriageStatus());
        Assert.Equal(new[] { "dispute" }, CommentKinds());
    }

    // -- rollback after an injected failure ---------------------------------------
    [Fact]
    public async Task Reclaim_rolls_back_the_owner_and_assignment_when_the_audit_comment_cannot_be_written()
    {
        await AssignTo(Previous);
        using (FailCommentInsert("reclaim"))
        {
            var failed = await Post("/api/triage/claim", null, _dev);
            Assert.Equal(500, failed.Code);
        }
        Assert.Equal("", TriageOwner());          // the triage write came first and must be undone
        Assert.Equal(Previous, Assignee());       // the assignment write came second and must be undone
        Assert.Empty(CommentKinds());
        // nothing is left half-done, so the same request works once the fault is gone
        Assert.Equal(200, (await Post("/api/triage/claim", null, _dev)).Code);
        Assert.Equal(Who.Dev, TriageOwner());
        Assert.Equal(Who.Dev, Assignee());
    }

    [Fact]
    public async Task Reclaim_rolls_back_the_triage_owner_when_the_assignment_update_fails()
    {
        await AssignTo(Previous);
        using (new Fault(Open, "assignments", "BEFORE UPDATE", "NEW.assignee_email IS DISTINCT FROM OLD.assignee_email"))
        {
            Assert.Equal(500, (await Post("/api/triage/claim", null, _dev)).Code);
        }
        Assert.Equal("", TriageOwner());
        Assert.Equal(Previous, Assignee());
        Assert.Empty(CommentKinds());
    }

    [Fact]
    public async Task Release_rolls_back_everything_when_the_audit_comment_cannot_be_written()
    {
        await AssignTo(""); // an assignment row with no assignee, so the claim sets both owner and assignee
        await Post("/api/triage/claim", null, _dev);
        using (FailCommentInsert("release"))
        {
            Assert.Equal(500, (await Post("/api/triage/release", new { assign_to = Handover }, _dev)).Code);
        }
        Assert.Equal(Who.Dev, TriageOwner());
        Assert.Equal(Who.Dev, Assignee());
        Assert.Empty(CommentKinds());
    }

    [Fact]
    public async Task Approving_a_dispute_rolls_back_when_the_comment_cannot_be_written()
    {
        var id = (await Post("/api/triage/dispute", new { reason = "Backported already" }, _dev)).At("dispute.id")!.GetValue<long>();
        using (FailCommentInsert("dispute"))
        {
            Assert.Equal(500, (await _c.Post($"/api/disputes/{id}/approve", new { }, _admin)).Code);
        }
        Assert.Equal("pending", DisputeStatus(id));   // still waiting: it can be approved again
        Assert.NotEqual("disputed", TriageStatus());
        Assert.Empty(CommentKinds());
        Assert.Equal(200, (await _c.Post($"/api/disputes/{id}/approve", new { }, _admin)).Code);
        Assert.Equal("approved", DisputeStatus(id));
    }

    [Fact]
    public async Task An_administrators_dispute_is_not_recorded_when_applying_it_fails()
    {
        using (FailCommentInsert("dispute"))
        {
            Assert.Equal(500, (await Post("/api/triage/dispute", new { reason = "Not affected" }, _admin)).Code);
        }
        Assert.Equal(0, Count("disputes"));
        Assert.Equal(0, Count("finding_comments"));
        Assert.NotEqual("disputed", TriageStatus());
    }

    [Fact]
    public async Task Rejecting_a_dispute_still_works_and_changes_only_the_dispute()
    {
        var id = (await Post("/api/triage/dispute", new { reason = "Backported already" }, _dev)).At("dispute.id")!.GetValue<long>();
        Assert.Equal(200, (await _c.Post($"/api/disputes/{id}/reject", new { note = "no" }, _admin)).Code);
        Assert.Equal("rejected", DisputeStatus(id));
        Assert.Empty(CommentKinds());
    }

    [Fact]
    public async Task A_worker_job_that_cannot_be_failed_stays_queued()
    {
        await AssignTo(Cfg.AutomationEmail);
        await Post("/api/triage/patch", new { final_verdict = "Patch Available" }, _admin);
        var made = await _c.Post("/api/automation/requests", new
        {
            package_name = "beta", branch = Branch, spec_path = Spec, cve_ids = new[] { FindingCve }, mode = "new_pr",
        }, _dev);
        Assert.Equal(200, made.Code);
        var id = made.At("request.id")!.GetValue<long>();
        // the CVE stops being ready, so the worker's claim is followed by marking the request failed
        await Post("/api/triage/patch", new { final_verdict = "No Patch Found" }, _admin);
        using (new Fault(Open, "automation_requests", "BEFORE UPDATE", "NEW.status = 'failed'"))
        {
            Assert.Equal(500, (await _c.Post("/api/automation/jobs/next", null, Who.AutomationKey)).Code);
        }
        using var conn = Open();
        Assert.Equal("queued", Sql.One(conn, "SELECT status FROM automation_requests WHERE id = @i", ("i", (int)id))!.Str("status"));
        // and once the fault is gone the worker's next poll fails it cleanly
        Assert.Equal(200, (await _c.Post("/api/automation/jobs/next", null, Who.AutomationKey)).Code);
        Assert.Equal("failed", Sql.One(conn, "SELECT status FROM automation_requests WHERE id = @i", ("i", (int)id))!.Str("status"));
    }

    // -- concurrency ------------------------------------------------------------------
    [Fact]
    public async Task Two_people_claiming_at_once_leave_one_holder_everywhere()
    {
        for (var round = 0; round < 15; round++)
        {
            Reset();
            await AssignTo("");
            var replies = await Task.WhenAll(Post("/api/triage/claim", null, _dev), Post("/api/triage/claim", null, _other));
            Assert.All(replies, r => Assert.Equal(200, r.Code));
            var owner = TriageOwner();
            Assert.Contains(owner, new[] { Who.Dev, Who.Other });
            Assert.Equal(owner, Assignee());                       // triage and assignment never disagree
            Assert.Equal(new[] { "reclaim" }, CommentKinds());     // the second claim took it from the first
        }
    }

    [Fact]
    public async Task Releasing_twice_at_once_succeeds_once_and_conflicts_once()
    {
        for (var round = 0; round < 15; round++)
        {
            Reset();
            await AssignTo("");
            await Post("/api/triage/claim", null, _dev);
            var replies = await Task.WhenAll(
                Post("/api/triage/release", new { assign_to = "n/a", reason = "first" }, _dev),
                Post("/api/triage/release", new { assign_to = "n/a", reason = "second" }, _dev));
            Assert.Equal(new[] { 200, 409 }, replies.Select(r => r.Code).OrderBy(x => x).ToArray());
            Assert.Equal("", TriageOwner());
            Assert.Equal("", Assignee());
            Assert.Equal(new[] { "release" }, CommentKinds());
        }
    }

    [Fact]
    public async Task A_claim_racing_a_release_never_splits_the_owner_from_the_assignment()
    {
        for (var round = 0; round < 15; round++)
        {
            Reset();
            await AssignTo("");
            await Post("/api/triage/claim", null, _dev);
            var claimTask = Post("/api/triage/claim", null, _other);
            var releaseTask = Post("/api/triage/release", new { assign_to = "n/a", reason = "stepping away" }, _dev);
            var claim = await claimTask;
            var release = await releaseTask;
            Assert.Equal(200, claim.Code);
            // release first: the claim then takes a free package. claim first: the release finds Dev no longer holds it.
            Assert.Contains(release.Code, new[] { 200, 409 });
            Assert.Equal(Who.Other, TriageOwner());
            Assert.Equal(Who.Other, Assignee());
            var kinds = CommentKinds();
            Assert.Equal(release.Code == 200 ? 1 : 0, kinds.Count(k => k == "release"));
            Assert.Equal(release.Code == 200 ? 0 : 1, kinds.Count(k => k == "reclaim"));
        }
    }

    [Fact]
    public async Task Two_decisions_on_one_dispute_at_once_apply_exactly_one()
    {
        for (var round = 0; round < 10; round++)
        {
            Reset();
            var id = (await Post("/api/triage/dispute", new { reason = "Backported already" }, _dev)).At("dispute.id")!.GetValue<long>();
            var approveTask = _c.Post($"/api/disputes/{id}/approve", new { }, _admin);
            var rejectTask = _c.Post($"/api/disputes/{id}/reject", new { }, _admin);
            var approve = await approveTask;
            var reject = await rejectTask;
            Assert.Equal(new[] { 200, 409 }, new[] { approve.Code, reject.Code }.OrderBy(x => x).ToArray());
            var approved = approve.Code == 200;
            Assert.Equal(approved ? "approved" : "rejected", DisputeStatus(id));
            Assert.Equal(approved ? new[] { "dispute" } : Array.Empty<string>(), CommentKinds());
            if (approved) Assert.Equal("disputed", TriageStatus());
        }
    }

    [Fact]
    public async Task Two_disputes_raised_at_once_leave_one_pending()
    {
        for (var round = 0; round < 10; round++)
        {
            Reset();
            var replies = await Task.WhenAll(
                Post("/api/triage/dispute", new { reason = "one" }, _dev),
                Post("/api/triage/dispute", new { reason = "two" }, _other));
            Assert.Equal(new[] { 200, 409 }, replies.Select(r => r.Code).OrderBy(x => x).ToArray());
            Assert.Equal(1, Count("disputes"));
        }
    }

    [Fact]
    public async Task Two_automation_requests_for_one_package_at_once_queue_exactly_one()
    {
        await AssignTo(Cfg.AutomationEmail);
        await Post("/api/triage/patch", new { final_verdict = "Patch Available" }, _admin);
        object Body() => new { package_name = "beta", branch = Branch, spec_path = Spec, cve_ids = new[] { FindingCve }, mode = "new_pr" };
        var replies = await Task.WhenAll(
            _c.Post("/api/automation/requests", Body(), _dev), _c.Post("/api/automation/requests", Body(), _other));
        Assert.Equal(new[] { 200, 409 }, replies.Select(r => r.Code).OrderBy(x => x).ToArray());
        Assert.Equal(1, Count("automation_requests"));
    }

    [Fact]
    public void Locking_or_writing_outside_a_transaction_is_refused_by_the_lock_helper()
    {
        using var conn = Open();
        Assert.Throws<InvalidOperationException>(() => Sql.LockXact(conn, "x"));
        using var tx = Sql.Begin(conn);
        Assert.Throws<InvalidOperationException>(() => Sql.Begin(conn));
    }
}
