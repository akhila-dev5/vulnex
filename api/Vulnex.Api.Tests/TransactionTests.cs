using Xunit;
using Microsoft.Extensions.DependencyInjection;

namespace Vulnex.Api.Tests;

[Collection("database")]
[Trait("Suite", "Workflow")]
public class TransactionTests
{
    const string Cve = "CVE-2024-0002";
    const string Branch = "3.0";
    const string Spec = "SPECS/beta/beta.spec";

    readonly ApiFactory _factory;
    readonly HttpClient _client;
    readonly string _admin;
    readonly string _dev;

    public TransactionTests(ApiFactory factory)
    {
        _factory = factory;
        _factory.ResetTriage();
        _client = factory.CreateClient();
        _admin = factory.AdminToken();
        _dev = factory.Token(Who.Dev, Cfg.RoleDeveloper);
    }

    [Fact]
    public async Task Reclaim_commits_owner_assignment_and_history_together()
    {
        var assigned = await _client.Post("/api/assignments", new
        {
            cve_id = Cve, package_name = "beta", assignee_email = "dev1.vulnex@gmail.com",
        }, _admin);
        Assert.Equal(200, assigned.Code);

        var reclaimed = await _client.Post("/api/triage/claim", new
        {
            cve_id = Cve, branch = Branch, spec_path = Spec,
        }, _dev);

        Assert.Equal(200, reclaimed.Code);
        Assert.Equal(Who.Dev, reclaimed.At("triage.owner").Text());
        Assert.Equal(Who.Dev, (await _client.Get("/api/findings?search=" + Cve)).At("items.0.assignment.assignee_email").Text());
        var comments = await _client.Get($"/api/triage/comments?cve_id={Cve}&branch={Branch}&spec_path={Uri.EscapeDataString(Spec)}");
        Assert.Single(comments.At("items")!.AsArray());
        Assert.Equal("reclaim", comments.At("items.0.kind").Text());
    }

    [Fact]
    public void Injected_failure_rolls_back_owner_assignment_and_history()
    {
        using var conn = _factory.Services.GetRequiredService<IDbFactory>().Open();
        Repo.CreateAssignment(conn, Cve, "beta", "owner/repo", "", "dev1.vulnex@gmail.com");

        Assert.Throws<InjectedFailure>(() => Sql.Transaction<int>(conn, tx =>
        {
            Repo.UpsertTriage(conn, Cve, Branch, Spec, new Dictionary<string, object?> { ["owner"] = Who.Dev }, tx);
            Repo.SetAssignee(conn, Cve, "beta", Who.Dev, tx);
            Repo.AddFindingComment(conn, Cve, Branch, Spec, "injected failure", Who.Dev, "reclaim", tx);
            throw new InjectedFailure();
        }));

        Assert.Null(Repo.GetTriage(conn, Cve, Branch, Spec));
        Assert.Equal("dev1.vulnex@gmail.com", Sql.One(conn,
            "SELECT assignee_email FROM assignments WHERE cve_id = @c AND package_name = @p", ("c", Cve), ("p", "beta"))?.Str("assignee_email"));
        Assert.Empty(Repo.FindingComments(conn, Cve, Branch, Spec));
    }

    [Fact]
    public async Task Concurrent_releases_have_one_winner_and_leave_consistent_state()
    {
        Assert.Equal(200, (await _client.Post("/api/assignments", new
        {
            cve_id = Cve, package_name = "beta", assignee_email = "dev1.vulnex@gmail.com",
        }, _admin)).Code);
        var claimed = await _client.Post("/api/triage/claim", new
        {
            cve_id = Cve, branch = Branch, spec_path = Spec,
        }, _dev);
        Assert.Equal(200, claimed.Code);

        var release = new
        {
            cve_id = Cve, branch = Branch, spec_path = Spec, assign_to = "dev2.vulnex@gmail.com",
        };
        var outcomes = await Task.WhenAll(
            _client.Post("/api/triage/release", release, _dev),
            _client.Post("/api/triage/release", release, _dev));

        Assert.Equal(1, outcomes.Count(r => r.Code == 200));
        Assert.Equal(1, outcomes.Count(r => r.Code == 409));
        var finding = await _client.Get("/api/findings?search=" + Cve);
        Assert.Equal("dev2.vulnex@gmail.com", finding.At("items.0.triage.owner").Text());
        Assert.Equal("dev2.vulnex@gmail.com", finding.At("items.0.assignment.assignee_email").Text());
        var comments = await _client.Get($"/api/triage/comments?cve_id={Cve}&branch={Branch}&spec_path={Uri.EscapeDataString(Spec)}");
        Assert.Equal(2, comments.At("items")!.AsArray().Count);
        Assert.Equal("reclaim", comments.At("items.0.kind").Text());
        Assert.Equal("release", comments.At("items.1.kind").Text());
    }

    [Fact]
    public async Task Concurrent_dispute_decisions_have_one_winner()
    {
        var dispute = await _client.Post("/api/triage/dispute", new
        {
            cve_id = Cve, branch = Branch, spec_path = Spec,
            reason = "UPSTREAM: not affected",
        }, _dev);
        Assert.Equal(200, dispute.Code);
        var id = dispute.At("dispute.id")!.ToString();

        var outcomes = await Task.WhenAll(
            _client.Post($"/api/disputes/{id}/approve", new { note = "agreed" }, _admin),
            _client.Post($"/api/disputes/{id}/reject", new { note = "need evidence" }, _admin));

        Assert.Equal(1, outcomes.Count(r => r.Code == 200));
        Assert.Equal(1, outcomes.Count(r => r.Code == 409));
        var status = await _client.Get("/api/disputes");
        Assert.Single(status.At("items")!.AsArray());
        Assert.Contains(status.At("items.0.status")?.Text(), new[] { "approved", "rejected" });
    }

    [Fact]
    public async Task Injected_dispute_failure_rolls_back_decision_triage_and_comment()
    {
        var created = await _client.Post("/api/triage/dispute", new
        {
            cve_id = Cve, branch = Branch, spec_path = Spec,
            reason = "UPSTREAM: not affected",
        }, _dev);
        Assert.Equal(200, created.Code);
        var id = created.At("dispute.id")!.ToString();

        using var conn = _factory.Services.GetRequiredService<IDbFactory>().Open();
        Assert.Throws<InjectedFailure>(() => Sql.Transaction<int>(conn, tx =>
        {
            Assert.NotNull(Repo.LockDispute(conn, tx, long.Parse(id)));
            var dispute = Repo.DecideDispute(conn, long.Parse(id), "approved", "test-admin", "agreed", tx);
            Assert.NotNull(dispute);
            Repo.AddFindingComment(conn, Cve, Branch, Spec, dispute!.Str("reason"), "test-admin", "dispute", tx);
            Repo.UpsertTriage(conn, Cve, Branch, Spec, new Dictionary<string, object?>
            {
                ["triage_status"] = "disputed",
                ["resolution_status"] = "disputed",
            }, tx);
            throw new InjectedFailure();
        }));

        Assert.Equal("pending", Sql.One(conn, "SELECT status FROM disputes WHERE id = @i", ("i", int.Parse(id)))?.Str("status"));
        Assert.Null(Repo.GetTriage(conn, Cve, Branch, Spec));
        Assert.Empty(Repo.FindingComments(conn, Cve, Branch, Spec));
    }

    [Fact]
    public void Injected_assignment_comment_failure_rolls_back_comment_and_timestamp()
    {
        using var conn = _factory.Services.GetRequiredService<IDbFactory>().Open();
        var assignment = Repo.CreateAssignment(conn, Cve, "beta", "owner/repo", "", "dev1.vulnex@gmail.com");
        var id = assignment.Long("id");
        var before = Sql.One(conn, "SELECT updated_at FROM assignments WHERE id = @i", ("i", (int)id))?.Str("updated_at");

        Assert.Throws<InjectedFailure>(() => Sql.Transaction<int>(conn, tx =>
        {
            Assert.NotNull(Repo.LockAssignment(conn, id, tx));
            Repo.AddComment(conn, id, "must roll back", "test-admin", tx);
            throw new InjectedFailure();
        }));

        Assert.Equal(before, Sql.One(conn, "SELECT updated_at FROM assignments WHERE id = @i", ("i", (int)id))?.Str("updated_at"));
        Assert.Empty(Sql.Query(conn, "SELECT * FROM assignment_comments WHERE assignment_id = @i", ("i", (int)id)));
    }

    sealed class InjectedFailure : Exception { }
}
