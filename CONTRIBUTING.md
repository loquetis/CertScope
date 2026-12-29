# Contributing to CertScope

Thanks for helping improve CertScope. This document explains how to report problems, suggest features, and submit changes.

By participating, you agree to follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Report bugs and suggest features

Use [GitHub Issues](https://github.com/loquetis/CertScope/issues):

- **Bugs:** open a [bug report](https://github.com/loquetis/CertScope/issues/new?template=bug_report.yml). Include the CertScope version, Windows version, steps to reproduce, expected and actual behavior, and any logs or screenshots.
- **Features:** open a [feature request](https://github.com/loquetis/CertScope/issues/new?template=feature_request.yml). Describe the problem, the change you want, and any alternatives you considered.

Do not open a public issue for a security vulnerability. Follow [SECURITY.md](SECURITY.md) instead.

## Development setup

CertScope is a .NET 8 solution:

- `src/CertScope.Core` — certificate checking library (`net8.0`)
- `src/CertScope.App` — Windows Forms desktop app and CLI (`net8.0-windows`)
- `tests/CertScope.Tests` — xUnit tests for the core library (`net8.0`)

Install the [.NET 8 SDK](https://dotnet.microsoft.com/download/dotnet/8.0). The desktop app targets Windows 10/11 x64. The core library and tests can be built on other platforms.

### Build, run, and test

From the repository root:

```bash
dotnet test -c Release
dotnet publish src/CertScope.App/CertScope.App.csproj -c Release -r win-x64 --self-contained \
  -p:PublishSingleFile=true \
  -p:IncludeNativeLibrariesForSelfExtract=true \
  -p:EnableCompressionInSingleFile=true \
  -p:EnableWindowsTargeting=true
```

`dotnet test -c Release` builds the solution and runs the tests. The publish command produces `CertScope.exe`.

On Windows you can also open `CertScope.sln` in Visual Studio, or run the app from source:

```bash
dotnet run --project src/CertScope.App/CertScope.App.csproj
```

`CertScope.exe --help` prints the command-line options. `--demo` opens the window with sample results and does not use the network.

## Coding style

Match the existing C# in the repository:

- Nullable reference types and implicit usings are enabled; language version is latest.
- Use file-scoped namespaces and keep public APIs on `CertScope.Core` covered by tests in `tests/CertScope.Tests`.
- Prefer the same naming and layout as nearby files. Tests use xUnit `[Fact]` and `[Theory]` methods.

## Pull requests

1. Fork the repository and clone your fork.
2. Create a branch from `main` for your change.
3. Make the change, then run `dotnet test -c Release` and confirm it passes.
4. Push the branch to your fork and open a pull request against `loquetis/CertScope`.
5. Fill in the pull request template: summary, related issue, type of change, and testing done.

Keep pull requests focused. Update documentation when behavior or commands change.
