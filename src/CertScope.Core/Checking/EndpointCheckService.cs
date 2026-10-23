using CertScope.Core.Evaluation;
using CertScope.Core.Models;
using CertScope.Core.Probing;

namespace CertScope.Core.Checking;

public interface IEndpointChecker
{
    Task<IReadOnlyList<EndpointCheckResult>> CheckAllAsync(
        IReadOnlyList<EndpointTarget> targets,
        ThresholdSettings thresholds,
        TimeSpan timeout,
        int maxParallel,
        IProgress<CheckProgress>? progress,
        CancellationToken cancellationToken);
}

public sealed class EndpointCheckService : IEndpointChecker
{
    private readonly IEndpointProbe _probe;
    private readonly EvaluationTrust? _trust;

    public EndpointCheckService(IEndpointProbe probe, EvaluationTrust? trust = null)
    {
        _probe = probe;
        _trust = trust;
    }

    public async Task<IReadOnlyList<EndpointCheckResult>> CheckAllAsync(
        IReadOnlyList<EndpointTarget> targets,
        ThresholdSettings thresholds,
        TimeSpan timeout,
        int maxParallel,
        IProgress<CheckProgress>? progress,
        CancellationToken cancellationToken)
    {
        thresholds.Validate();
        var results = new EndpointCheckResult[targets.Count];
        if (targets.Count == 0)
            return results;

        using var gate = new SemaphoreSlim(Math.Clamp(maxParallel, 1, 64));
        var completed = 0;
        var tasks = new Task[targets.Count];
        for (var i = 0; i < targets.Count; i++)
        {
            var index = i;
            tasks[i] = Task.Run(async () =>
            {
                var acquired = false;
                try
                {
                    try
                    {
                        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
                        acquired = true;
                    }
                    catch (OperationCanceledException)
                    {
                        results[index] = EndpointCheckResult.Failed(targets[index], "Check cancelled.", DateTimeOffset.UtcNow);
                        return;
                    }

                    try
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        results[index] = await CheckOneAsync(targets[index], thresholds, timeout, cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        results[index] = EndpointCheckResult.Failed(targets[index], "Check cancelled.", DateTimeOffset.UtcNow);
                    }
                    catch (Exception ex)
                    {
                        results[index] = EndpointCheckResult.Failed(targets[index], $"Could not check {targets[index].Host}:{targets[index].Port}. {ex.Message}", DateTimeOffset.UtcNow);
                    }
                }
                finally
                {
                    if (acquired)
                        gate.Release();
                    var done = Interlocked.Increment(ref completed);
                    progress?.Report(new CheckProgress(done, targets.Count, index, results[index]));
                }
            });
        }

        await Task.WhenAll(tasks).ConfigureAwait(false);
        for (var i = 0; i < results.Length; i++)
            results[i] ??= EndpointCheckResult.Failed(targets[i], "Check cancelled.", DateTimeOffset.UtcNow);
        return results;
    }

    private async Task<EndpointCheckResult> CheckOneAsync(
        EndpointTarget target,
        ThresholdSettings thresholds,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        ProbeCapture capture;
        try
        {
            capture = await _probe.ProbeAsync(target, timeout, cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            var reason = cancellationToken.IsCancellationRequested
                ? "Check cancelled."
                : $"Timed out after {Math.Max(1, (int)Math.Round(timeout.TotalSeconds))} seconds waiting for a response from {target.Host}:{target.Port}.";
            return EndpointCheckResult.Failed(target, reason, DateTimeOffset.UtcNow);
        }
        catch (Exception ex)
        {
            return EndpointCheckResult.Failed(target, ProbeErrors.Explain(ex, target), DateTimeOffset.UtcNow);
        }

        using (capture)
            return CertificateEvaluator.Evaluate(target, capture, thresholds, DateTimeOffset.UtcNow, _trust);
    }
}
