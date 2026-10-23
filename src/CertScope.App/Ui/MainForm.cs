using CertScope.Core;
using CertScope.Core.Checking;
using CertScope.Core.Demo;
using CertScope.Core.Evaluation;
using CertScope.Core.Export;
using CertScope.Core.Models;
using CertScope.Core.Parsing;
using CertScope.Core.Persistence;
using CertScope.Core.Probing;
using CertScope.Core.Reporting;
using CertScope.Core.Store;

namespace CertScope.App;

internal sealed class MainForm : Form
{
    private readonly bool _demo;
    private readonly IEndpointChecker _checker;
    private readonly List<EndpointRow> _endpoints = new();
    private readonly List<StoreCertificateRecord> _store = new();
    private readonly DataGridView _endpointsGrid = new();
    private readonly DataGridView _storeGrid = new();
    private readonly DetailPanel _endpointDetails = new();
    private readonly DetailPanel _storeDetails = new();
    private readonly Label _status = new() { AutoSize = true, Text = "Ready.", ForeColor = Theme.Muted };
    private readonly ProgressBar _progress = new() { Width = 180, Height = 18, Style = ProgressBarStyle.Continuous };
    private readonly CheckBox _expiringOnly = new() { AutoSize = true, Text = "Expiring or expired only", Margin = new Padding(8, 8, 8, 8) };
    private readonly Label _storeNote = new() { AutoSize = true, ForeColor = Theme.Muted, Margin = new Padding(0, 8, 8, 8) };
    private readonly FlowLayoutPanel _toolbar = new();
    private readonly SplitContainer _endpointSplit = new();
    private readonly TabControl _tabs = new();
    private readonly Font _statusFont;
    private readonly List<ToolTip> _toolTips = new();
    private UserSettings _settings;
    private CancellationTokenSource? _checkCancellation;
    private bool _busy;
    private string _endpointSort = "Host";
    private bool _endpointSortAscending = true;
    private string _storeSort = "DaysLeft";
    private bool _storeSortAscending = true;
    private int _nextId = 1;
    private bool _storeLoaded;

    private static readonly string[] EndpointPackedColumns =
    {
        "Host", "Port", "Status", "DaysLeft", "Expires", "SubjectCn", "Issuer", "Chain", "Hostname", "Error"
    };

    private static readonly string[] StorePackedColumns =
    {
        "Location", "Store", "SubjectCn", "Issuer", "Expires", "DaysLeft", "Status", "Thumbprint", "Key"
    };

    public MainForm(bool demo)
    {
        _demo = demo;
        _checker = new EndpointCheckService(new TlsEndpointProbe());
        _settings = UserSettingsStore.Load(UserSettingsStore.DefaultPath);
        _statusFont = Theme.Ui(9f, FontStyle.Bold);

        Text = AppInfo.Name;
        Font = Theme.Ui(9f);
        BackColor = Theme.Page;
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96, 96);
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(1000, 680);
        Size = new Size(1280, 800);
        KeyPreview = true;

        var header = BuildHeader();
        BuildToolbar();
        BuildEndpointTab();
        BuildStoreTab();
        _tabs.Dock = DockStyle.Fill;
        var statusBar = BuildStatusBar();

        Controls.Add(_tabs);
        Controls.Add(statusBar);
        Controls.Add(_toolbar);
        Controls.Add(header);

        _endpointDetails.ExportRequested += (_, args) => ExportCertificate(args);
        _storeDetails.ExportRequested += (_, args) => ExportCertificate(args);
        _expiringOnly.CheckedChanged += (_, _) => BindStore();
        Load += (_, _) => OnFirstShown();
    }

    protected override void OnSizeChanged(EventArgs e)
    {
        base.OnSizeChanged(e);
        LayoutToolbar();
    }

    private void LayoutToolbar()
    {
        var width = Math.Max(200, ClientSize.Width);
        _toolbar.MaximumSize = new Size(width, 800);
        var preferred = _toolbar.GetPreferredSize(new Size(width, 0));
        if (preferred.Height > 0 && _toolbar.Height < preferred.Height)
            _toolbar.Height = preferred.Height;
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        LayoutSplit();
        LayoutToolbar();
        FitGrids();
        var area = Screen.FromControl(this).WorkingArea;
        if (Width > area.Width || Height > area.Height)
        {
            Size = new Size(Math.Min(Width, area.Width), Math.Min(Height, area.Height));
            CenterToScreen();
        }
    }

    private void FitGrids()
    {
        Theme.FitColumns(_endpointsGrid, EndpointPackedColumns);
        Theme.FitColumns(_storeGrid, StorePackedColumns);
    }

    protected override void OnDpiChanged(DpiChangedEventArgs e)
    {
        base.OnDpiChanged(e);
        LayoutToolbar();
        LayoutSplit();
        FitGrids();
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (keyData == Keys.F5 && !_busy)
        {
            _ = CheckAsync(selectedOnly: false);
            return true;
        }

        if (keyData == Keys.Delete && !_busy && _tabs.SelectedIndex == 0)
        {
            RemoveSelected();
            return true;
        }

        return base.ProcessCmdKey(ref msg, keyData);
    }

    private Control BuildHeader()
    {
        var header = new Panel { Dock = DockStyle.Top, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, BackColor = Theme.Navy, Padding = new Padding(16, 12, 16, 14) };
        header.Paint += (_, e) =>
        {
            using var brush = new SolidBrush(Theme.Teal);
            e.Graphics.FillRectangle(brush, 0, header.Height - 4, header.Width, 4);
        };
        var title = new Label
        {
            AutoSize = true,
            Text = AppInfo.Name,
            Font = Theme.Ui(20f, FontStyle.Bold),
            ForeColor = Color.White
        };
        var tagline = new Label
        {
            AutoSize = true,
            Text = AppInfo.Tagline,
            Font = Theme.Ui(9.5f),
            ForeColor = Color.FromArgb(210, 224, 238),
            Margin = new Padding(0, 2, 0, 0)
        };
        var version = new Label
        {
            AutoSize = true,
            Text = "v" + AppInfo.Version,
            Font = Theme.Ui(10f, FontStyle.Bold),
            ForeColor = Color.FromArgb(153, 246, 228),
            Anchor = AnchorStyles.Right,
            Margin = new Padding(16, 8, 0, 0)
        };
        var words = new FlowLayoutPanel
        {
            AutoSize = true,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            Dock = DockStyle.Fill,
            BackColor = Theme.Navy
        };
        words.Controls.Add(title);
        words.Controls.Add(tagline);
        var table = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 2,
            BackColor = Theme.Navy
        };
        table.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        table.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        table.Controls.Add(words, 0, 0);
        table.Controls.Add(version, 1, 0);
        header.Controls.Add(table);
        return header;
    }

    private void BuildToolbar()
    {
        _toolbar.Dock = DockStyle.Top;
        _toolbar.AutoSize = true;
        _toolbar.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        _toolbar.WrapContents = true;
        _toolbar.Padding = new Padding(12, 10, 12, 2);
        _toolbar.BackColor = Theme.Page;
        AddCommand("Add", "Add one or more hosts", primary: true, () => AddEndpoints(pasteClipboard: false));
        AddCommand("Paste list", "Paste hosts from the clipboard", primary: false, () => AddEndpoints(pasteClipboard: true));
        AddCommand("Import", "Import a CSV or text file", primary: false, ImportEndpoints);
        AddCommand("Remove", "Remove the selected endpoints", primary: false, RemoveSelected);
        AddCommand("Check all", "Check every endpoint (F5)", primary: true, () => _ = CheckAsync(false));
        AddCommand("Check selected", "Check the highlighted rows", primary: false, () => _ = CheckAsync(true));
        AddCommand("Cancel", "Stop the check that is running", primary: false, CancelCheck);
        AddCommand("Save list", "Save the endpoint list", primary: false, SaveList);
        AddCommand("Load list", "Replace the list with a saved file", primary: false, LoadList);
        AddCommand("Export CSV", "Export the grid to CSV", primary: false, () => ExportReport(html: false));
        AddCommand("Export HTML", "Export an HTML report", primary: false, () => ExportReport(html: true));
        AddCommand("Settings", "Warning windows, timeout, and parallelism", primary: false, EditSettings);
        AddCommand("About", "Version, scheduling, and what CertScope checks", primary: false, () => new AboutDialog().ShowDialog(this));
    }

    private void AddCommand(string text, string tip, bool primary, Action action)
    {
        var button = Theme.Button(text, primary);
        button.Click += (_, _) => action();
        var toolTip = new ToolTip { ShowAlways = true, AutoPopDelay = 8000 };
        toolTip.SetToolTip(button, tip);
        _toolTips.Add(toolTip);
        _toolbar.Controls.Add(button);
    }

    private void BuildEndpointTab()
    {
        Theme.StyleGrid(_endpointsGrid);
        Theme.AddColumn(_endpointsGrid, "Host", "Host", 160);
        Theme.AddColumn(_endpointsGrid, "Port", "Port", 64);
        Theme.AddColumn(_endpointsGrid, "Status", "Status", 96);
        Theme.AddColumn(_endpointsGrid, "DaysLeft", "Days Left", 96);
        Theme.AddColumn(_endpointsGrid, "Expires", "Expires", 104);
        Theme.AddColumn(_endpointsGrid, "SubjectCn", "Subject CN", 160);
        Theme.AddColumn(_endpointsGrid, "Issuer", "Issuer", 160);
        Theme.AddColumn(_endpointsGrid, "Chain", "Chain Valid", 116);
        Theme.AddColumn(_endpointsGrid, "Hostname", "Hostname Match", 148);
        Theme.AddColumn(_endpointsGrid, "Error", "Error", 220);
        Theme.AddColumn(_endpointsGrid, "Sans", "SANs", 180);
        Theme.AddColumn(_endpointsGrid, "Key", "Key", 100);
        Theme.AddColumn(_endpointsGrid, "Signature", "Signature Alg", 150);
        Theme.AddColumn(_endpointsGrid, "Tls", "TLS Version", 110);
        Theme.AddColumn(_endpointsGrid, "Checked", "Last Checked", 160);
        _endpointsGrid.ColumnHeaderMouseClick += (_, e) => SortEndpoints(_endpointsGrid.Columns[e.ColumnIndex].Name);
        _endpointsGrid.SelectionChanged += (_, _) => ShowEndpointSelection();
        _endpointsGrid.CellFormatting += EndpointCellFormatting;
        _endpointsGrid.CellToolTipTextNeeded += (_, e) =>
        {
            if (e.RowIndex >= 0 && e.ColumnIndex >= 0)
                e.ToolTipText = _endpointsGrid.Rows[e.RowIndex].Cells[e.ColumnIndex].Value?.ToString() ?? "";
        };

        _endpointSplit.Orientation = Orientation.Horizontal;
        _endpointSplit.Dock = DockStyle.Fill;
        _endpointSplit.SplitterWidth = 6;
        _endpointSplit.Panel1.Controls.Add(_endpointsGrid);
        _endpointSplit.Panel2.Controls.Add(_endpointDetails);
        _endpointSplit.BackColor = Theme.Line;

        var page = new TabPage("Endpoints") { BackColor = Theme.Page, Padding = new Padding(8) };
        page.Controls.Add(_endpointSplit);
        _tabs.TabPages.Add(page);
    }

    private void BuildStoreTab()
    {
        Theme.StyleGrid(_storeGrid);
        Theme.AddColumn(_storeGrid, "Location", "Location", 130);
        Theme.AddColumn(_storeGrid, "Store", "Store", 150);
        Theme.AddColumn(_storeGrid, "SubjectCn", "Subject CN", 220);
        Theme.AddColumn(_storeGrid, "Issuer", "Issuer", 200);
        Theme.AddColumn(_storeGrid, "Expires", "Expires", 110);
        Theme.AddColumn(_storeGrid, "DaysLeft", "Days Left", 90);
        Theme.AddColumn(_storeGrid, "Status", "Status", 100);
        Theme.AddColumn(_storeGrid, "Thumbprint", "Thumbprint", 280);
        Theme.AddColumn(_storeGrid, "Key", "Private Key", 110);
        _storeGrid.ColumnHeaderMouseClick += (_, e) => SortStore(_storeGrid.Columns[e.ColumnIndex].Name);
        _storeGrid.SelectionChanged += (_, _) => ShowStoreSelection();
        _storeGrid.CellFormatting += StoreCellFormatting;
        _storeGrid.CellToolTipTextNeeded += (_, e) =>
        {
            if (e.RowIndex >= 0 && e.ColumnIndex >= 0)
                e.ToolTipText = _storeGrid.Rows[e.RowIndex].Cells[e.ColumnIndex].Value?.ToString() ?? "";
        };

        var refresh = Theme.Button("Refresh stores", primary: true);
        refresh.Click += (_, _) => _ = LoadStoreAsync(force: true);
        var bar = new FlowLayoutPanel { Dock = DockStyle.Top, AutoSize = true, WrapContents = true, Padding = new Padding(0, 0, 0, 8) };
        bar.Controls.Add(refresh);
        bar.Controls.Add(_expiringOnly);
        bar.Controls.Add(_storeNote);

        var split = new SplitContainer { Orientation = Orientation.Horizontal, Dock = DockStyle.Fill, SplitterWidth = 6 };
        split.Panel1.Controls.Add(_storeGrid);
        split.Panel2.Controls.Add(_storeDetails);
        var page = new TabPage("Certificate stores") { BackColor = Theme.Page, Padding = new Padding(8) };
        page.Controls.Add(split);
        page.Controls.Add(bar);
        _tabs.TabPages.Add(page);
        _tabs.SelectedIndexChanged += (_, _) =>
        {
            if (_tabs.SelectedIndex == 1)
                _ = LoadStoreAsync(force: false);
        };
        page.Resize += (_, _) => PlaceSplit(split, 0.44);
    }

    private Control BuildStatusBar()
    {
        var bar = new TableLayoutPanel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            ColumnCount = 2,
            Padding = new Padding(12, 8, 12, 8),
            BackColor = Color.White
        };
        bar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        bar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        bar.Controls.Add(_status, 0, 0);
        bar.Controls.Add(_progress, 1, 0);
        _progress.Visible = false;
        return bar;
    }

    private void OnFirstShown()
    {
        _toolbar.MaximumSize = new Size(Math.Max(200, ClientSize.Width), 400);
        LayoutSplit();
        if (_demo)
        {
            var snapshot = DemoCatalog.Create(DateTimeOffset.UtcNow);
            var thresholds = _settings.Thresholds();
            foreach (var result in snapshot.Results)
                _endpoints.Add(new EndpointRow(_nextId++, new EndpointTarget(result.Host, result.Port, result.Mode, result.OriginalInput), CertificateEvaluator.Reclassify(result, thresholds, snapshot.AsOf)));
            _store.AddRange(snapshot.StoreCertificates.Select(record => StoreCertificateMapper.Reclassify(record, thresholds, snapshot.AsOf)));
            _storeLoaded = true;
            _storeNote.Text = "Demo data — these certificates are not installed on this computer.";
            BindEndpoints();
            var critical = _endpoints.FindIndex(row => row.Result.Status == CheckStatus.Expiring && row.Result.IsCritical);
            SelectEndpoint(critical >= 0 ? critical : 0);
            SetStatus(Summarize(_endpoints.Select(row => row.Result)) + " Demo data, no network traffic.");
            return;
        }

        _storeNote.Text = "LocalMachine stores may be empty unless CertScope is allowed to read them.";
        SetStatus("Add a host, paste a list, or import a file.");
        _endpointDetails.ShowResult(null);
    }

    private void LayoutSplit() => PlaceSplit(_endpointSplit, 0.32);

    private void PlaceSplit(SplitContainer split, double ratio)
    {
        if (split.Height < 80 || split.Width < 80)
            return;
        try
        {
            var min = Math.Max(120, (int)(96 * DeviceDpi / 96f));
            split.Panel1MinSize = 0;
            split.Panel2MinSize = 0;
            var distance = (int)(split.Height * ratio);
            var max = split.Height - split.SplitterWidth - 80;
            if (max > 80)
                split.SplitterDistance = Math.Clamp(distance, 80, max);
            split.Panel1MinSize = Math.Min(min, split.SplitterDistance);
            split.Panel2MinSize = Math.Min(min, split.Height - split.SplitterDistance - split.SplitterWidth);
        }
        catch (InvalidOperationException)
        {
            // The split container rejects distances while it is still being created.
        }
    }

    private void AddEndpoints(bool pasteClipboard)
    {
        if (_busy)
            return;
        string? seed = null;
        if (pasteClipboard)
        {
            try
            {
                if (Clipboard.ContainsText())
                    seed = Clipboard.GetText();
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "The clipboard could not be read. " + ex.Message, AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            }
        }

        using var dialog = new AddEndpointsDialog(seed);
        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;
        AcceptParsed(EndpointParser.ParseList(dialog.EndpointText));
    }

    private void ImportEndpoints()
    {
        if (_busy)
            return;
        using var dialog = new OpenFileDialog
        {
            Title = "Import endpoints",
            Filter = "Endpoint lists (*.txt;*.csv)|*.txt;*.csv|All files (*.*)|*.*"
        };
        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;
        try
        {
            AcceptParsed(EndpointParser.ParseList(File.ReadAllText(dialog.FileName)));
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void AcceptParsed(EndpointParseResult parsed)
    {
        var (added, skipped) = EndpointListFile.Merge(_endpoints.Select(row => row.Target).ToArray(), parsed.Endpoints);
        foreach (var endpoint in added)
            _endpoints.Add(new EndpointRow(_nextId++, endpoint, EndpointCheckResult.Pending(endpoint)));
        BindEndpoints();
        if (_endpoints.Count > 0 && _endpointsGrid.SelectedRows.Count == 0)
            SelectEndpoint(_endpoints.Count - added.Count);
        var message = $"Added {added.Count}.";
        if (skipped > 0)
            message += $" {skipped} already in the list.";
        if (parsed.Errors.Count > 0)
        {
            var preview = string.Join(Environment.NewLine, parsed.Errors.Take(8));
            MessageBox.Show(this, message + Environment.NewLine + Environment.NewLine + preview, AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        SetStatus(message);
    }

    private void RemoveSelected()
    {
        if (_busy)
            return;
        var ids = SelectedEndpointIds();
        if (ids.Count == 0)
            return;
        _endpoints.RemoveAll(row => ids.Contains(row.Id));
        BindEndpoints();
        SetStatus($"Removed {ids.Count}.");
    }

    private async Task CheckAsync(bool selectedOnly)
    {
        if (_busy)
            return;
        var rows = selectedOnly
            ? _endpoints.Where(row => SelectedEndpointIds().Contains(row.Id)).ToList()
            : _endpoints.ToList();
        if (rows.Count == 0)
        {
            SetStatus(selectedOnly ? "Select at least one endpoint." : "Add an endpoint before checking.");
            return;
        }

        _busy = true;
        SetCommandsEnabled(false);
        _progress.Visible = true;
        _progress.Minimum = 0;
        _progress.Maximum = rows.Count;
        _progress.Value = 0;
        _checkCancellation = new CancellationTokenSource();
        var token = _checkCancellation.Token;
        var progress = new Progress<CheckProgress>(update =>
        {
            if (IsDisposed || update.Latest is null || update.Index < 0 || update.Index >= rows.Count)
                return;
            rows[update.Index].Result = update.Latest;
            PaintEndpoint(rows[update.Index]);
            _progress.Value = Math.Min(update.Completed, _progress.Maximum);
            _status.Text = $"Checking {update.Completed} of {update.Total} — {update.Latest.Host}:{update.Latest.Port}";
        });

        try
        {
            var results = await _checker.CheckAllAsync(
                rows.Select(row => row.Target).ToArray(),
                _settings.Thresholds(),
                TimeSpan.FromSeconds(_settings.TimeoutSeconds),
                _settings.MaxParallel,
                progress,
                token);
            for (var i = 0; i < results.Count && i < rows.Count; i++)
                rows[i].Result = results[i];
            BindEndpoints();
            SetStatus(Summarize(rows.Select(row => row.Result)));
        }
        catch (Exception ex)
        {
            SetStatus(ex.Message);
            MessageBox.Show(this, ex.Message, AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            _checkCancellation.Dispose();
            _checkCancellation = null;
            _busy = false;
            _progress.Visible = false;
            SetCommandsEnabled(true);
        }
    }

    private void CancelCheck() => _checkCancellation?.Cancel();

    private void SaveList()
    {
        if (_endpoints.Count == 0)
        {
            SetStatus("There are no endpoints to save.");
            return;
        }

        using var dialog = new SaveFileDialog
        {
            Title = "Save endpoint list",
            Filter = "Text list (*.txt)|*.txt|CSV (*.csv)|*.csv",
            FileName = "endpoints.txt"
        };
        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;
        var targets = _endpoints.Select(row => row.Target).ToArray();
        var text = dialog.FilterIndex == 2 ? EndpointListFile.SerializeCsv(targets) : EndpointListFile.Serialize(targets);
        File.WriteAllText(dialog.FileName, text);
        SetStatus($"Saved {targets.Length} endpoints.");
    }

    private void LoadList()
    {
        if (_busy)
            return;
        using var dialog = new OpenFileDialog
        {
            Title = "Load endpoint list",
            Filter = "Endpoint lists (*.txt;*.csv)|*.txt;*.csv|All files (*.*)|*.*"
        };
        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;
        try
        {
            var parsed = EndpointParser.ParseList(File.ReadAllText(dialog.FileName));
            _endpoints.Clear();
            foreach (var endpoint in parsed.Endpoints)
                _endpoints.Add(new EndpointRow(_nextId++, endpoint, EndpointCheckResult.Pending(endpoint)));
            BindEndpoints();
            if (parsed.Errors.Count > 0)
                MessageBox.Show(this, string.Join(Environment.NewLine, parsed.Errors.Take(8)), AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            SetStatus($"Loaded {_endpoints.Count} endpoints.");
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void ExportReport(bool html)
    {
        if (_endpoints.Count == 0)
        {
            SetStatus("There are no results to export.");
            return;
        }

        using var dialog = new SaveFileDialog
        {
            Title = html ? "Export HTML report" : "Export CSV",
            Filter = html ? "HTML report (*.html)|*.html" : "CSV (*.csv)|*.csv",
            FileName = html ? "certscope-report.html" : "certscope-report.csv"
        };
        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;
        var results = _endpoints.Select(row => row.Result).ToArray();
        var text = html
            ? HtmlReportExporter.Build(results, _settings.Thresholds(), DateTimeOffset.Now)
            : CsvReportExporter.Build(results);
        File.WriteAllText(dialog.FileName, text);
        SetStatus($"Exported {results.Length} rows.");
    }

    private void ExportCertificate(ExportCertEventArgs args)
    {
        if (args.Certificate is null || args.Certificate.RawData.Length == 0)
            return;
        var pem = args.Extension.Equals(".pem", StringComparison.OrdinalIgnoreCase);
        using var dialog = new SaveFileDialog
        {
            Title = pem ? "Export PEM" : "Export certificate",
            Filter = pem ? "PEM certificate (*.pem)|*.pem" : "DER certificate (*.cer)|*.cer",
            FileName = SafeFileName(args.Certificate.SubjectCn) + args.Extension
        };
        if (dialog.ShowDialog(this) != DialogResult.OK)
            return;
        if (pem)
            File.WriteAllText(dialog.FileName, CertificateFileExporter.ToPem(args.Certificate));
        else
            File.WriteAllBytes(dialog.FileName, CertificateFileExporter.ToCer(args.Certificate));
        SetStatus($"Saved {Path.GetFileName(dialog.FileName)}.");
    }

    private void EditSettings()
    {
        using var dialog = new SettingsDialog(_settings);
        if (dialog.ShowDialog(this) != DialogResult.OK || dialog.Settings is null)
            return;
        _settings = dialog.Settings;
        try
        {
            UserSettingsStore.Save(UserSettingsStore.DefaultPath, _settings);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "The settings could not be saved. " + ex.Message, AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        var now = DateTimeOffset.UtcNow;
        var thresholds = _settings.Thresholds();
        foreach (var row in _endpoints)
            row.Result = CertificateEvaluator.Reclassify(row.Result, thresholds, now);
        for (var i = 0; i < _store.Count; i++)
            _store[i] = StoreCertificateMapper.Reclassify(_store[i], thresholds, now);
        BindEndpoints();
        BindStore();
        SetStatus($"Warning window {_settings.WarnDays} days, critical {_settings.CriticalDays} days.");
    }

    private async Task LoadStoreAsync(bool force)
    {
        if (_demo)
        {
            BindStore();
            return;
        }

        if (_storeLoaded && !force)
            return;
        _storeNote.Text = "Reading certificate stores…";
        var thresholds = _settings.Thresholds();
        try
        {
            var read = await Task.Run(() => CertificateStoreReader.Read(thresholds, DateTimeOffset.UtcNow));
            _store.Clear();
            _store.AddRange(read.Certificates);
            _storeLoaded = true;
            BindStore();
            _storeNote.Text = read.Errors.Count == 0
                ? $"{read.Certificates.Count} certificates."
                : string.Join(" ", read.Errors.Take(2));
        }
        catch (Exception ex)
        {
            _storeNote.Text = ex.Message;
        }
    }

    private void BindEndpoints()
    {
        var selected = SelectedEndpointIds().FirstOrDefault();
        _endpoints.Sort((left, right) => CompareEndpoints(left.Result, right.Result, _endpointSort, _endpointSortAscending));
        _endpointsGrid.Rows.Clear();
        foreach (var row in _endpoints)
        {
            var index = _endpointsGrid.Rows.Add(EndpointCells(row.Result));
            _endpointsGrid.Rows[index].Tag = row.Id;
        }

        Theme.FitColumns(_endpointsGrid, EndpointPackedColumns);
        ApplySortGlyph(_endpointsGrid, _endpointSort, _endpointSortAscending);
        if (selected != 0)
        {
            var match = _endpoints.FindIndex(row => row.Id == selected);
            if (match >= 0)
                SelectEndpoint(match);
        }

        ShowEndpointSelection();
    }

    private void PaintEndpoint(EndpointRow row)
    {
        foreach (DataGridViewRow gridRow in _endpointsGrid.Rows)
        {
            if (gridRow.Tag is int id && id == row.Id)
            {
                var values = EndpointCells(row.Result);
                for (var i = 0; i < values.Length; i++)
                    gridRow.Cells[i].Value = values[i];
                return;
            }
        }
    }

    private void BindStore()
    {
        IEnumerable<StoreCertificateRecord> rows = _store;
        if (_expiringOnly.Checked)
            rows = rows.Where(record => record.Status is CheckStatus.Expiring or CheckStatus.Expired);
        var list = rows.ToList();
        list.Sort((left, right) => CompareStore(left, right, _storeSort, _storeSortAscending));
        _storeGrid.Rows.Clear();
        foreach (var record in list)
        {
            var index = _storeGrid.Rows.Add(
                record.Location,
                record.StoreName,
                record.SubjectCn,
                record.Issuer,
                ReportText.Date(record.Expires),
                record.DaysLeft.ToString(),
                ReportText.Status(record.Status, record.IsCritical),
                record.ThumbprintSha1,
                record.HasPrivateKey ? "Yes" : "No");
            _storeGrid.Rows[index].Tag = record;
        }

        Theme.FitColumns(_storeGrid, StorePackedColumns);
        ApplySortGlyph(_storeGrid, _storeSort, _storeSortAscending);
        ShowStoreSelection();
    }

    private void SortEndpoints(string column)
    {
        if (_busy)
            return;
        if (_endpointSort == column)
            _endpointSortAscending = !_endpointSortAscending;
        else
        {
            _endpointSort = column;
            _endpointSortAscending = true;
        }

        BindEndpoints();
    }

    private void SortStore(string column)
    {
        if (_storeSort == column)
            _storeSortAscending = !_storeSortAscending;
        else
        {
            _storeSort = column;
            _storeSortAscending = true;
        }

        BindStore();
    }

    private void ShowEndpointSelection()
    {
        var id = SelectedEndpointIds().FirstOrDefault();
        var row = _endpoints.FirstOrDefault(item => item.Id == id);
        _endpointDetails.ShowResult(row?.Result);
    }

    private void ShowStoreSelection()
    {
        if (_storeGrid.CurrentRow?.Tag is not StoreCertificateRecord record)
        {
            _storeDetails.ShowResult(null);
            return;
        }

        _storeDetails.ShowResult(new EndpointCheckResult
        {
            Host = record.SubjectCn,
            SubjectCn = record.SubjectCn,
            Subject = record.Subject,
            Issuer = record.Issuer,
            Key = record.Key,
            SignatureAlgorithm = record.SignatureAlgorithm,
            Status = record.Status,
            IsCritical = record.IsCritical,
            DaysLeft = record.DaysLeft,
            Expires = record.Expires,
            NotBefore = record.NotBefore,
            ChainValid = record.TrustProblems.Count == 0 ? true : false,
            Problems = record.Problems,
            TrustProblems = record.TrustProblems,
            ProbeSucceeded = true,
            Chain = new[] { new ChainLink { Certificate = record.Certificate } },
            LastChecked = DateTimeOffset.Now
        });
    }

    private void EndpointCellFormatting(object? sender, DataGridViewCellFormattingEventArgs e)
    {
        if (e.RowIndex < 0 || _endpointsGrid.Columns[e.ColumnIndex].Name != "Status")
            return;
        if (_endpointsGrid.Rows[e.RowIndex].Tag is not int id)
            return;
        var row = _endpoints.FirstOrDefault(item => item.Id == id);
        if (row is null)
            return;
        var colors = Theme.StatusColors(row.Result.Status, row.Result.IsCritical);
        e.CellStyle!.ForeColor = colors.Fore;
        e.CellStyle.BackColor = colors.Back;
        e.CellStyle.SelectionForeColor = colors.Fore;
        e.CellStyle.SelectionBackColor = colors.Back;
        e.CellStyle.Font = _statusFont;
    }

    private void StoreCellFormatting(object? sender, DataGridViewCellFormattingEventArgs e)
    {
        if (e.RowIndex < 0 || _storeGrid.Columns[e.ColumnIndex].Name != "Status")
            return;
        if (_storeGrid.Rows[e.RowIndex].Tag is not StoreCertificateRecord record)
            return;
        var colors = Theme.StatusColors(record.Status, record.IsCritical);
        e.CellStyle!.ForeColor = colors.Fore;
        e.CellStyle.BackColor = colors.Back;
        e.CellStyle.SelectionForeColor = colors.Fore;
        e.CellStyle.SelectionBackColor = colors.Back;
        e.CellStyle.Font = _statusFont;
    }

    private void SelectEndpoint(int index)
    {
        if (index < 0 || index >= _endpointsGrid.Rows.Count)
            return;
        _endpointsGrid.ClearSelection();
        _endpointsGrid.Rows[index].Selected = true;
        _endpointsGrid.CurrentCell = _endpointsGrid.Rows[index].Cells[0];
    }

    private List<int> SelectedEndpointIds()
        => _endpointsGrid.SelectedRows.Cast<DataGridViewRow>().Select(row => row.Tag).OfType<int>().ToList();

    private void SetCommandsEnabled(bool enabled)
    {
        foreach (Control control in _toolbar.Controls)
            control.Enabled = enabled || control.Text == "Cancel";
    }

    private void SetStatus(string text) => _status.Text = text;

    private static object[] EndpointCells(EndpointCheckResult result) => new object[]
    {
        result.Host,
        result.Port,
        ReportText.Status(result),
        ReportText.Days(result.DaysLeft),
        ReportText.Date(result.Expires),
        result.SubjectCn,
        result.Issuer,
        ReportText.YesNo(result.ChainValid),
        ReportText.YesNo(result.HostnameMatch),
        result.Error,
        result.Sans,
        result.Key,
        result.SignatureAlgorithm,
        result.TlsVersion,
        ReportText.Timestamp(result.LastChecked == default ? null : result.LastChecked)
    };

    private static int CompareEndpoints(EndpointCheckResult left, EndpointCheckResult right, string column, bool ascending)
    {
        var comparison = column switch
        {
            "Port" => left.Port.CompareTo(right.Port),
            "DaysLeft" => Nullable.Compare(left.DaysLeft, right.DaysLeft),
            "Expires" => Nullable.Compare(left.Expires, right.Expires),
            "Checked" => left.LastChecked.CompareTo(right.LastChecked),
            "Status" => string.Compare(ReportText.Status(left), ReportText.Status(right), StringComparison.OrdinalIgnoreCase),
            "Host" => string.Compare(left.Host, right.Host, StringComparison.OrdinalIgnoreCase),
            "SubjectCn" => string.Compare(left.SubjectCn, right.SubjectCn, StringComparison.OrdinalIgnoreCase),
            "Sans" => string.Compare(left.Sans, right.Sans, StringComparison.OrdinalIgnoreCase),
            "Issuer" => string.Compare(left.Issuer, right.Issuer, StringComparison.OrdinalIgnoreCase),
            "Error" => string.Compare(left.Error, right.Error, StringComparison.OrdinalIgnoreCase),
            "Key" => string.Compare(left.Key, right.Key, StringComparison.OrdinalIgnoreCase),
            "Signature" => string.Compare(left.SignatureAlgorithm, right.SignatureAlgorithm, StringComparison.OrdinalIgnoreCase),
            "Tls" => string.Compare(left.TlsVersion, right.TlsVersion, StringComparison.OrdinalIgnoreCase),
            "Chain" => string.Compare(ReportText.YesNo(left.ChainValid), ReportText.YesNo(right.ChainValid), StringComparison.OrdinalIgnoreCase),
            "Hostname" => string.Compare(ReportText.YesNo(left.HostnameMatch), ReportText.YesNo(right.HostnameMatch), StringComparison.OrdinalIgnoreCase),
            _ => string.Compare(left.Host, right.Host, StringComparison.OrdinalIgnoreCase)
        };
        return ascending ? comparison : -comparison;
    }

    private static int CompareStore(StoreCertificateRecord left, StoreCertificateRecord right, string column, bool ascending)
    {
        var comparison = column switch
        {
            "DaysLeft" => left.DaysLeft.CompareTo(right.DaysLeft),
            "Expires" => left.Expires.CompareTo(right.Expires),
            "Status" => string.Compare(ReportText.Status(left.Status, left.IsCritical), ReportText.Status(right.Status, right.IsCritical), StringComparison.OrdinalIgnoreCase),
            "Location" => string.Compare(left.Location, right.Location, StringComparison.OrdinalIgnoreCase),
            "Store" => string.Compare(left.StoreName, right.StoreName, StringComparison.OrdinalIgnoreCase),
            "SubjectCn" => string.Compare(left.SubjectCn, right.SubjectCn, StringComparison.OrdinalIgnoreCase),
            "Issuer" => string.Compare(left.Issuer, right.Issuer, StringComparison.OrdinalIgnoreCase),
            "Thumbprint" => string.Compare(left.ThumbprintSha1, right.ThumbprintSha1, StringComparison.OrdinalIgnoreCase),
            _ => left.DaysLeft.CompareTo(right.DaysLeft)
        };
        return ascending ? comparison : -comparison;
    }

    private static void ApplySortGlyph(DataGridView grid, string column, bool ascending)
    {
        foreach (DataGridViewColumn candidate in grid.Columns)
        {
            candidate.HeaderCell.SortGlyphDirection = candidate.Name == column
                ? ascending ? SortOrder.Ascending : SortOrder.Descending
                : SortOrder.None;
        }
    }

    private static string Summarize(IEnumerable<EndpointCheckResult> results)
    {
        var list = results.ToList();
        var ok = list.Count(result => result.Status == CheckStatus.Ok);
        var critical = list.Count(result => result.Status == CheckStatus.Expiring && result.IsCritical);
        var expiring = list.Count(result => result.Status == CheckStatus.Expiring && !result.IsCritical);
        var expired = list.Count(result => result.Status == CheckStatus.Expired);
        var errors = list.Count(result => result.Status == CheckStatus.Error);
        return $"Checked {list.Count}: {ok} OK, {expiring} expiring, {critical} critical, {expired} expired, {errors} errors.";
    }

    private static string SafeFileName(string name)
    {
        var cleaned = string.Concat(name.Select(character => Path.GetInvalidFileNameChars().Contains(character) ? '_' : character)).Trim();
        return cleaned.Length == 0 ? "certificate" : cleaned;
    }

    private sealed class EndpointRow
    {
        public EndpointRow(int id, EndpointTarget target, EndpointCheckResult result)
        {
            Id = id;
            Target = target;
            Result = result;
        }

        public int Id { get; }
        public EndpointTarget Target { get; }
        public EndpointCheckResult Result { get; set; }
    }
}
