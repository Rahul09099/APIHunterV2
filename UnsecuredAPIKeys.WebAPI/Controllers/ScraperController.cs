using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using UnsecuredAPIKeys.Data;
using UnsecuredAPIKeys.Providers;
using UnsecuredAPIKeys.Services;
using UnsecuredAPIKeys.Services.Telegram;
using UnsecuredAPIKeys.WebAPI.Services;


namespace UnsecuredAPIKeys.WebAPI.Controllers;

[ApiController]
[Route("api/[controller]")]
public class ScraperController : ControllerBase
{
    private readonly DBContext _dbContext;
    private readonly IDbContextFactory<DBContext> _dbContextFactory;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly BackgroundJobManager _jobManager;
    private readonly DashboardAccessService _accessService;
    private readonly ICredentialGrantEvaluator _grantEvaluator;
    private readonly CredentialMaterialAccessService _materialAccessService;
    private readonly SearchProviderAdapterRegistry _adapterRegistry;
    private readonly IServiceScopeFactory _scopeFactory;

    public ScraperController(
        DBContext dbContext,
        IDbContextFactory<DBContext> dbContextFactory,
        IHttpClientFactory httpClientFactory,
        BackgroundJobManager jobManager,
        DashboardAccessService accessService,
        ICredentialGrantEvaluator grantEvaluator,
        CredentialMaterialAccessService materialAccessService,
        SearchProviderAdapterRegistry adapterRegistry,
        IServiceScopeFactory scopeFactory)
    {
        _dbContext = dbContext;
        _dbContextFactory = dbContextFactory;
        _httpClientFactory = httpClientFactory;
        _jobManager = jobManager;
        _accessService = accessService;
        _grantEvaluator = grantEvaluator;
        _materialAccessService = materialAccessService;
        _adapterRegistry = adapterRegistry;
        _scopeFactory = scopeFactory;
    }

    private async Task<bool> IsAdministratorAsync(string? nodeToken, string? accessToken)
    {
        if (_accessService.TryGetSession(accessToken, out var session) && session is not null)
        {
            return session.Role == DashboardAccessRole.Admin;
        }

        return !string.IsNullOrEmpty(nodeToken) &&
               await _dbContext.TelegramSubscribers.AnyAsync(s => s.NodeToken == nodeToken && s.IsAdmin);
    }

    /// <summary>
    /// Start the scraper service in the background
    /// </summary>
    [HttpPost("start")]
    [ServiceFilter(typeof(SchedulingReadinessFilter))]
    public async Task<IActionResult> StartScraper(
        [FromHeader(Name = "X-Node-Token")] string? nodeToken,
        [FromHeader(Name = "X-Access-Token")] string? accessToken,
        [FromQuery] string? group = null,
        [FromQuery] bool deep = false)
    {
        if (!await IsAdministratorAsync(nodeToken, accessToken))
            return Unauthorized(new { message = "Admin access required" });

        var targetGroup = string.IsNullOrWhiteSpace(group) ? null : group.Trim();
        var jobName = targetGroup is null ? "Scraper" : $"Scraper-{targetGroup}";

        var isAlreadyRunning = targetGroup is null
            ? _jobManager.GetAllJobs().Any(j => (j.JobType == "Scraper" || j.JobType == "AutoScraper-All" || j.JobType.StartsWith("Scraper-")) && j.Status == "Running")
            : _jobManager.GetAllJobs().Any(j => j.JobType == jobName && j.Status == "Running");
        if (isAlreadyRunning) return Conflict(new { message = "A scraper job is already running." });

        var legacyKinds = new[]
        {
            UnsecuredAPIKeys.Data.Common.SearchProviderEnum.GitHub,
            UnsecuredAPIKeys.Data.Common.SearchProviderEnum.GitLab,
            UnsecuredAPIKeys.Data.Common.SearchProviderEnum.Sourcegraph,
            UnsecuredAPIKeys.Data.Common.SearchProviderEnum.HuggingFace,
            UnsecuredAPIKeys.Data.Common.SearchProviderEnum.AzureDevOps
        };
        var hasTokens = await _grantEvaluator.ApplyAuthorization(
                _dbContext.SearchProviderTokens.Where(t =>
                    t.IsEnabled &&
                    ((int)t.SearchProvider == 0 || legacyKinds.Contains(t.SearchProvider))),
                SchedulerPrincipal.System)
            .AnyAsync();

        if (!hasTokens)
        {
            return BadRequest(new { 
                message = "Scraper cannot start: No enabled search-provider credentials configured in database. Add a GitHub, GitLab, Sourcegraph, Hugging Face, or Azure DevOps credential first." 
            });
        }

        var jobId = _jobManager.StartJob(jobName, async (cancellationToken) =>
        {
            // The HTTP request scope is disposed as soon as this response is sent, so the
            // background job must create and own its own service scope.
            using var scope = _scopeFactory.CreateScope();
            var scopedProvider = scope.ServiceProvider;
            var scraper = new ScraperService(
                scopedProvider.GetRequiredService<DBContext>(),
                scopedProvider.GetRequiredService<IDbContextFactory<DBContext>>(),
                scopedProvider.GetRequiredService<IHttpClientFactory>(),
                grantEvaluator: scopedProvider.GetRequiredService<ICredentialGrantEvaluator>(),
                materialAccessService: scopedProvider.GetRequiredService<CredentialMaterialAccessService>(),
                adapterRegistry: scopedProvider.GetRequiredService<SearchProviderAdapterRegistry>());

            if (targetGroup is null)
            {
                await scraper.RunScrapeAllGroupsAsync(null, cancellationToken);
            }
            else
            {
                await scraper.RunScrapeByGroupAsync(targetGroup, deep, null, cancellationToken);
            }
        });

        return Ok(new { 
            message = "Scraper started successfully",
            jobId = jobId,
            status = "Running",
            group = targetGroup ?? "All",
            mode = deep ? "Deep" : "Lite"
        });
    }

    /// <summary>
    /// Stop a running scraper job
    /// </summary>
    [HttpPost("stop/{jobId}")]
    public async Task<IActionResult> StopScraper(
        string jobId,
        [FromHeader(Name = "X-Node-Token")] string? nodeToken,
        [FromHeader(Name = "X-Access-Token")] string? accessToken)
    {
        if (!await IsAdministratorAsync(nodeToken, accessToken))
            return Unauthorized(new { message = "Admin access required" });

        var success = _jobManager.StopJob(jobId);
        
        if (success)
        {
            return Ok(new { message = "Scraper stop requested", jobId = jobId });
        }
        
        return NotFound(new { message = "Job not found or already completed", jobId = jobId });
    }

    /// <summary>
    /// Get status of a scraper job
    /// </summary>
    [HttpGet("status/{jobId}")]
    public async Task<IActionResult> GetJobStatus(
        string jobId,
        [FromHeader(Name = "X-Node-Token")] string? nodeToken,
        [FromHeader(Name = "X-Access-Token")] string? accessToken)
    {
        if (!await IsAdministratorAsync(nodeToken, accessToken))
            return Unauthorized(new { message = "Admin access required" });

        var jobInfo = _jobManager.GetJobInfo(jobId);
        
        if (jobInfo == null)
        {
            return NotFound(new { message = "Job not found", jobId = jobId });
        }
        
        return Ok(jobInfo);
    }

    /// <summary>
    /// Get all scraper jobs
    /// </summary>
    [HttpGet("jobs")]
    public async Task<IActionResult> GetAllJobs(
        [FromHeader(Name = "X-Node-Token")] string? nodeToken,
        [FromHeader(Name = "X-Access-Token")] string? accessToken)
    {
        if (!await IsAdministratorAsync(nodeToken, accessToken))
            return Unauthorized(new { message = "Admin access required" });

        var jobs = _jobManager.GetAllJobs()
            .Where(j => j.JobType == "Scraper" || j.JobType == "AutoScraper-All" || j.JobType.StartsWith("Scraper-"));
        
        return Ok(jobs);
    }
}
