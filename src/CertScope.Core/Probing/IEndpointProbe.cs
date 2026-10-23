using CertScope.Core.Models;

namespace CertScope.Core.Probing;

public interface IEndpointProbe
{
    Task<ProbeCapture> ProbeAsync(EndpointTarget target, TimeSpan timeout, CancellationToken cancellationToken);
}
