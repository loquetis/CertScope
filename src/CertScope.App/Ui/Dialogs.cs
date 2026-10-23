using CertScope.Core;
using CertScope.Core.Parsing;
using CertScope.Core.Persistence;

namespace CertScope.App;

internal sealed class AddEndpointsDialog : Form
{
    private readonly TextBox _input = new();
    private readonly Label _preview = new();

    public AddEndpointsDialog(string? initialText)
    {
        Text = "Add endpoints";
        Font = Theme.Ui(9f);
        StartPosition = FormStartPosition.CenterParent;
        MinimumSize = new Size(480, 360);
        Size = new Size(640, 460);
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96, 96);
        BackColor = Theme.Page;
        Padding = new Padding(12);

        var hint = new Label
        {
            AutoSize = true,
            MaximumSize = new Size(560, 240),
            ForeColor = Theme.Muted,
            Text = "One host, host:port, or URL per line. Paste a list, or separate hosts with spaces, commas, or semicolons. Port 443 is assumed. Ports 25 and 587 use SMTP STARTTLS, 143 IMAP, 110 POP3, and 3389 RDP."
        };
        _input.Multiline = true;
        _input.ScrollBars = ScrollBars.Vertical;
        _input.WordWrap = true;
        _input.AcceptsReturn = true;
        _input.AcceptsTab = false;
        _input.Font = Theme.Ui(10f);
        _input.Dock = DockStyle.Fill;
        _input.Text = initialText ?? "";
        _input.TextChanged += (_, _) => RefreshPreview();
        _preview.AutoSize = true;
        _preview.ForeColor = Theme.Ink;
        _preview.Margin = new Padding(0, 8, 0, 8);

        var buttons = new FlowLayoutPanel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false,
            Padding = new Padding(0, 8, 0, 0)
        };
        var cancel = Theme.Button("Cancel", primary: false);
        var ok = Theme.Button("Add endpoints", primary: true);
        cancel.DialogResult = DialogResult.Cancel;
        ok.DialogResult = DialogResult.OK;
        buttons.Controls.Add(ok);
        buttons.Controls.Add(cancel);
        AcceptButton = ok;
        CancelButton = cancel;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 1,
            RowCount = 4
        };
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.Controls.Add(hint, 0, 0);
        layout.Controls.Add(_input, 0, 1);
        layout.Controls.Add(_preview, 0, 2);
        layout.Controls.Add(buttons, 0, 3);
        Controls.Add(layout);
        RefreshPreview();
    }

    public string EndpointText => _input.Text;

    private void RefreshPreview()
    {
        var parsed = EndpointParser.ParseList(_input.Text);
        _preview.Text = parsed.Endpoints.Count == 0 && parsed.Errors.Count == 0
            ? "Nothing recognized yet."
            : $"{parsed.Endpoints.Count} endpoint{(parsed.Endpoints.Count == 1 ? "" : "s")} recognized"
              + (parsed.Errors.Count == 0 ? "." : $", {parsed.Errors.Count} line{(parsed.Errors.Count == 1 ? "" : "s")} skipped.");
    }
}

internal sealed class SettingsDialog : Form
{
    private readonly NumericUpDown _warn = new() { Minimum = 0, Maximum = 3650, Width = 90 };
    private readonly NumericUpDown _critical = new() { Minimum = 0, Maximum = 3650, Width = 90 };
    private readonly NumericUpDown _timeout = new() { Minimum = 3, Maximum = 180, Width = 90 };
    private readonly NumericUpDown _parallel = new() { Minimum = 1, Maximum = 64, Width = 90 };
    private readonly Label _error = new() { AutoSize = true, ForeColor = Color.FromArgb(153, 27, 27) };

    public SettingsDialog(UserSettings current)
    {
        Text = "Check settings";
        Font = Theme.Ui(9f);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MinimizeBox = false;
        MaximizeBox = false;
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96, 96);
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        MinimumSize = new Size(420, 280);
        Padding = new Padding(16);
        BackColor = Color.White;

        _warn.Value = current.WarnDays;
        _critical.Value = current.CriticalDays;
        _timeout.Value = current.TimeoutSeconds;
        _parallel.Value = current.MaxParallel;

        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 2, Padding = new Padding(4) };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        AddRow(layout, 0, "Warn when a certificate expires within (days)", _warn);
        AddRow(layout, 1, "Critical when it expires within (days)", _critical);
        AddRow(layout, 2, "Per-endpoint timeout (seconds)", _timeout);
        AddRow(layout, 3, "Parallel checks", _parallel);
        layout.Controls.Add(_error, 0, 4);
        layout.SetColumnSpan(_error, 2);

        var note = new Label
        {
            AutoSize = true,
            MaximumSize = new Size(460, 360),
            ForeColor = Theme.Muted,
            Margin = new Padding(0, 8, 0, 8),
            Text = "Critical days must be less than or equal to the warning window. These values are saved for the next time you open CertScope. The command-line checker uses its own flags and does not read this file."
        };
        layout.Controls.Add(note, 0, 5);
        layout.SetColumnSpan(note, 2);

        var buttons = new FlowLayoutPanel
        {
            AutoSize = true,
            FlowDirection = FlowDirection.RightToLeft,
            WrapContents = false,
            Dock = DockStyle.Fill,
            Margin = new Padding(0, 8, 0, 0)
        };
        var cancel = Theme.Button("Cancel", primary: false);
        var save = Theme.Button("Save", primary: true);
        cancel.DialogResult = DialogResult.Cancel;
        save.Click += (_, _) => TrySave();
        buttons.Controls.Add(save);
        buttons.Controls.Add(cancel);
        layout.Controls.Add(buttons, 0, 6);
        layout.SetColumnSpan(buttons, 2);
        AcceptButton = save;
        CancelButton = cancel;
        Controls.Add(layout);
    }

    public UserSettings? Settings { get; private set; }

    private void TrySave()
    {
        var settings = new UserSettings
        {
            WarnDays = (int)_warn.Value,
            CriticalDays = (int)_critical.Value,
            TimeoutSeconds = (int)_timeout.Value,
            MaxParallel = (int)_parallel.Value
        };
        try
        {
            settings.Validate();
        }
        catch (Exception ex)
        {
            _error.Text = ex.Message;
            return;
        }

        Settings = settings;
        DialogResult = DialogResult.OK;
        Close();
    }

    private static void AddRow(TableLayoutPanel layout, int row, string label, Control input)
    {
        var caption = new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(0, 8, 16, 8) };
        input.Margin = new Padding(0, 6, 0, 6);
        layout.Controls.Add(caption, 0, row);
        layout.Controls.Add(input, 1, row);
    }
}

internal sealed class AboutDialog : Form
{
    public AboutDialog()
    {
        Text = "About CertScope";
        Font = Theme.Ui(9f);
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MinimizeBox = false;
        MaximizeBox = false;
        AutoScaleMode = AutoScaleMode.Dpi;
        AutoScaleDimensions = new SizeF(96, 96);
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        MinimumSize = new Size(460, 320);
        Padding = new Padding(18);
        BackColor = Color.White;

        var title = new Label
        {
            AutoSize = true,
            Font = Theme.Ui(18f, FontStyle.Bold),
            ForeColor = Theme.Navy,
            Text = $"{AppInfo.Name} {AppInfo.Version}"
        };
        var body = new Label
        {
            AutoSize = true,
            MaximumSize = new Size(460, 520),
            Margin = new Padding(0, 10, 0, 0),
            Text =
                $"{AppInfo.Tagline}\n\n" +
                "CertScope sits with FolderScope, NetScope, and ADScope: small Windows tools for people who keep systems running.\n\n" +
                "It checks TLS endpoints (including LDAPS, RDP, and STARTTLS for SMTP, IMAP, and POP3), explains chain problems in plain language, and lists certificates in the Windows certificate stores.\n\n" +
                "Schedule it with:\n" +
                "CertScope.exe --check list.txt --csv report.csv --warn 30 --critical 7\n\n" +
                "A nonzero exit code means a certificate is expiring, expired, or could not be checked. Pass --demo to open this window with sample results and no network traffic."
        };
        var close = Theme.Button("Close", primary: true);
        close.DialogResult = DialogResult.OK;
        close.Margin = new Padding(0, 16, 0, 0);
        AcceptButton = close;
        CancelButton = close;

        var layout = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false
        };
        layout.Controls.Add(title);
        layout.Controls.Add(body);
        layout.Controls.Add(close);
        Controls.Add(layout);
    }
}
