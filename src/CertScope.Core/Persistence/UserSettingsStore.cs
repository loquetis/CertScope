using System.Text.Json;
using System.Text.Json.Serialization;
using CertScope.Core.Models;

namespace CertScope.Core.Persistence;

public sealed class UserSettings
{
    public int WarnDays { get; set; } = 30;
    public int CriticalDays { get; set; } = 7;
    public int TimeoutSeconds { get; set; } = 20;
    public int MaxParallel { get; set; } = 8;

    public ThresholdSettings Thresholds() => new()
    {
        WarnDays = WarnDays,
        CriticalDays = CriticalDays
    };

    public void Validate()
    {
        Thresholds().Validate();
        if (TimeoutSeconds is < 3 or > 180)
            throw new ArgumentOutOfRangeException(nameof(TimeoutSeconds), "Timeout must be between 3 and 180 seconds.");
        if (MaxParallel is < 1 or > 64)
            throw new ArgumentOutOfRangeException(nameof(MaxParallel), "Parallel checks must be between 1 and 64.");
    }
}

public static class UserSettingsStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public static string DefaultPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
        "CertScope",
        "settings.json");

    public static UserSettings Load(string path)
    {
        try
        {
            if (!File.Exists(path))
                return new UserSettings();
            var dto = JsonSerializer.Deserialize<SettingsDto>(File.ReadAllText(path), JsonOptions);
            var settings = new UserSettings
            {
                WarnDays = dto?.WarnDays ?? 30,
                CriticalDays = dto?.CriticalDays ?? 7,
                TimeoutSeconds = dto?.TimeoutSeconds ?? 20,
                MaxParallel = dto?.MaxParallel ?? 8
            };
            settings.Validate();
            return settings;
        }
        catch (Exception ex) when (ex is IOException or JsonException or ArgumentException)
        {
            return new UserSettings();
        }
    }

    public static void Save(string path, UserSettings settings)
    {
        settings.Validate();
        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);
        var json = JsonSerializer.Serialize(new SettingsDto
        {
            WarnDays = settings.WarnDays,
            CriticalDays = settings.CriticalDays,
            TimeoutSeconds = settings.TimeoutSeconds,
            MaxParallel = settings.MaxParallel
        }, JsonOptions);
        File.WriteAllText(path, json);
    }

    private sealed class SettingsDto
    {
        public int? WarnDays { get; set; }
        public int? CriticalDays { get; set; }
        public int? TimeoutSeconds { get; set; }
        public int? MaxParallel { get; set; }
    }
}
