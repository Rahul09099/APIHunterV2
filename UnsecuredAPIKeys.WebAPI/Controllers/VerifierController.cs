using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using UnsecuredAPIKeys.Data;
using UnsecuredAPIKeys.Data.Common;
using UnsecuredAPIKeys.Services;
using UnsecuredAPIKeys.Services.Telegram;
using UnsecuredAPIKeys.WebAPI.Services;

namespace UnsecuredAPIKeys.WebAPI.Controllers;

[ApiController]
[Route("api/[controller]")]
public class VerifierController : ControllerBase
{
    private readonly DBContext _dbContext;
    private readonly IServiceScopeFactory _scopeFactory;
    private readonly BackgroundJobManager _jobManager;
    private readonly DatabaseService _dbService;
    private readonly DashboardAccessService _accessService;

    public VerifierController(
        DBContext dbContext,
        IServiceScopeFactory scopeFactory,
        BackgroundJobManager jobManager,
        DatabaseService dbService,
        DashboardAccessService accessService)
    {
        _dbContext = dbContext;
        _scopeFactory = scopeFactory;
        _jobManager = jobManager;
        _dbService = dbService;
        _accessService = accessService;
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
    /// Start the verifier service for all API types or specific types
    /// </summary>
    /// <param name="apiTypes">Optional comma-separated list of API types (e.g., "OpenAI,Anthropic")</param>
    /// <param name="reverify">Set to true to only re-verify existing valid keys</param>
    /// <param name="includeInvalid">Set to true to sweep keys previously marked Invalid</param>
    /// <param name="sweepBefore">Optional cutoff for the invalid sweep; defaults to the job start time</param>
    [HttpPost("start")]
    public async Task<IActionResult> StartVerifier(
        [FromHeader(Name = "X-Node-Token")] string? nodeToken,
        [FromHeader(Name = "X-Access-Token")] string? accessToken,
        [FromQuery] string? apiTypes = null,
        [FromQuery] bool reverify = false,
        [FromQuery] bool includeInvalid = false,
        [FromQuery] DateTime? sweepBefore = null,
        [FromQuery] bool skipLegacy = false)
    {
        if (!await IsAdministratorAsync(nodeToken, accessToken))
            return Unauthorized(new { message = "Admin access required" });

        var isAlreadyRunning = _jobManager.GetAllJobs().Any(j => j.JobType == "Verifier" && j.Status == "Running");
        if (isAlreadyRunning) return Conflict(new { message = "A verifier job is already running." });

        var sweepCutoff = includeInvalid ? (sweepBefore ?? DateTime.UtcNow) : (DateTime?)null;

        HashSet<ApiTypeEnum>? selectedTypes = null;
        
        if (!string.IsNullOrEmpty(apiTypes))
        {
            selectedTypes = new HashSet<ApiTypeEnum>();
            var typeNames = apiTypes.Split(',', StringSplitOptions.RemoveEmptyEntries);
            
            foreach (var typeName in typeNames)
            {
                if (Enum.TryParse<ApiTypeEnum>(typeName.Trim(), true, out var apiType))
                {
                    selectedTypes.Add(apiType);
                }
            }
        }

        var jobId = _jobManager.StartJob("Verifier", async (cancellationToken) =>
        {
            using var scope = _scopeFactory.CreateScope();
            var dbContext = scope.ServiceProvider.GetRequiredService<DBContext>();
            var dbContextFactory = scope.ServiceProvider.GetRequiredService<IDbContextFactory<DBContext>>();
            var httpClientFactory = scope.ServiceProvider.GetRequiredService<IHttpClientFactory>();
            var verifier = new VerifierService(
                dbContext,
                dbContextFactory,
                httpClientFactory,
                selectedTypes,
                reverify,
                includeInvalid: includeInvalid,
                invalidSweepCutoff: sweepCutoff,
                skipLegacyProviders: skipLegacy);
            await verifier.RunAsync(cancellationToken);
        });

        var typesList = selectedTypes != null 
            ? string.Join(", ", selectedTypes) 
            : "All API Types";

        return Ok(new { 
            message = includeInvalid ? "Invalid-key sweep started" : "Verifier started successfully",
            jobId = jobId,
            apiTypes = typesList,
            includeInvalid,
            skipLegacy,
            sweepCutoffUtc = sweepCutoff,
            status = "Running"
        });
    }

    /// <summary>
    /// Stop a running verifier job
    /// </summary>
    [HttpPost("stop/{jobId}")]
    public async Task<IActionResult> StopVerifier(
        string jobId,
        [FromHeader(Name = "X-Node-Token")] string? nodeToken,
        [FromHeader(Name = "X-Access-Token")] string? accessToken)
    {
        if (!await IsAdministratorAsync(nodeToken, accessToken))
            return Unauthorized(new { message = "Admin access required" });

        var success = _jobManager.StopJob(jobId);
        
        if (success)
        {
            return Ok(new { message = "Verifier stop requested", jobId = jobId });
        }
        
        return NotFound(new { message = "Job not found or already completed", jobId = jobId });
    }

    /// <summary>
    /// Get status of a verifier job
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
    /// Get all verifier jobs
    /// </summary>
    [HttpGet("jobs")]
    public async Task<IActionResult> GetAllJobs(
        [FromHeader(Name = "X-Node-Token")] string? nodeToken,
        [FromHeader(Name = "X-Access-Token")] string? accessToken)
    {
        if (!await IsAdministratorAsync(nodeToken, accessToken))
            return Unauthorized(new { message = "Admin access required" });

        var jobs = _jobManager.GetAllJobs()
            .Where(j => j.JobType == "Verifier");
        
        return Ok(jobs);
    }

    /// <summary>
    /// Coverage report for an invalid-key sweep. Rows with
    /// LastCheckedUTC >= checkedBefore have been re-checked by the sweep.
    /// When invalidPending reaches 0, every Invalid row older than the cutoff
    /// has been re-checked once under the current claimant logic.
    /// </summary>
    [HttpGet("invalid-sweep/status")]
    public async Task<IActionResult> InvalidSweepStatus(
        [FromHeader(Name = "X-Node-Token")] string? nodeToken,
        [FromHeader(Name = "X-Access-Token")] string? accessToken,
        [FromQuery] DateTime? checkedBefore = null)
    {
        if (!await IsAdministratorAsync(nodeToken, accessToken))
            return Unauthorized(new { message = "Admin access required" });

        var cutoff = checkedBefore ?? DateTime.UtcNow;

        var statusCounts = await _dbContext.APIKeys
            .GroupBy(k => k.Status)
            .Select(g => new { Status = g.Key, Count = g.Count() })
            .ToListAsync();

        var invalidPending = await _dbContext.APIKeys.CountAsync(k =>
            k.Status == ApiStatusEnum.Invalid &&
            (k.LastCheckedUTC == null || k.LastCheckedUTC < cutoff));

        var invalidRechecked = await _dbContext.APIKeys.CountAsync(k =>
            k.Status == ApiStatusEnum.Invalid && k.LastCheckedUTC >= cutoff);

        var recovered = await _dbContext.APIKeys.CountAsync(k =>
            (k.Status == ApiStatusEnum.Valid || k.Status == ApiStatusEnum.ValidNoCredits) &&
            k.LastCheckedUTC >= cutoff);

        var pendingByType = await _dbContext.APIKeys
            .Where(k => k.Status == ApiStatusEnum.Invalid &&
                (k.LastCheckedUTC == null || k.LastCheckedUTC < cutoff))
            .GroupBy(k => k.ApiType)
            .Select(g => new { ApiType = g.Key, Pending = g.Count() })
            .OrderByDescending(x => x.Pending)
            .Take(25)
            .ToListAsync();

        return Ok(new
        {
            checkedBefore = cutoff,
            total = statusCounts.Sum(x => x.Count),
            byStatus = statusCounts.ToDictionary(x => x.Status.ToString(), x => x.Count),
            invalidPending,
            invalidRechecked,
            recoveredSinceCutoff = recovered,
            pendingByType = pendingByType.Select(x => new
            {
                apiType = x.ApiType.ToString(),
                value = (int)x.ApiType,
                pending = x.Pending
            })
        });
    }

    /// <summary>
    /// Get list of available API types
    /// </summary>
    [HttpGet("api-types")]
    public IActionResult GetApiTypes()
    {
        var apiTypes = Enum.GetValues<ApiTypeEnum>()
            .Where(t => t != ApiTypeEnum.Unknown)
            .Select(t => new { 
                name = t.ToString(), 
                value = (int)t,
                category = DatabaseService.GetCategoryForApiType(t).ToString()
            });
        
        return Ok(apiTypes);
    }
}
