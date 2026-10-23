using CertScope.Core.Evaluation;
using CertScope.Core.Models;
using CertScope.Core.Reporting;

namespace CertScope.App;

internal sealed class DetailPanel : UserControl
{
    private static readonly string[] PropertyNames =
    {
        "Subject", "Issuer", "Valid from", "Valid to", "Days left", "SANs", "Key", "Signature", "SHA-1", "SHA-256", "TLS version"
    };

    private readonly Label _title = new();
    private readonly ListBox _chain = new();
    private readonly DataGridView _properties = new();
    private readonly Label _problemsTitle = new();
    private readonly Label _problems = new();
    private readonly Button _cer;
    private readonly Button _pem;
    private readonly Button _copy;
    private readonly SplitContainer _split = new();
    private readonly TableLayoutPanel _right = new();
    private IReadOnlyList<ChainLink> _links = Array.Empty<ChainLink>();
    private EndpointCheckResult? _result;
    private string _rawText = "";
    private int _chainTextWidth;

    public DetailPanel()
    {
        Dock = DockStyle.Fill;
        BackColor = Color.White;

        _title.AutoSize = true;
        _title.AutoEllipsis = false;
        _title.Font = Theme.Ui(11f, FontStyle.Bold);
        _title.ForeColor = Theme.Navy;
        _title.Text = "Certificate details";
        _title.Margin = new Padding(4, 8, 12, 8);
        _title.MaximumSize = new Size(640, 64);

        _chain.IntegralHeight = false;
        _chain.HorizontalScrollbar = false;
        _chain.BorderStyle = BorderStyle.None;
        _chain.DrawMode = DrawMode.OwnerDrawFixed;
        _chain.Dock = DockStyle.Fill;
        _chain.BackColor = Color.White;
        _chain.Font = Theme.Ui(9.5f);
        _chain.DrawItem += DrawChainItem;
        _chain.SelectedIndexChanged += (_, _) => ShowSelectedLink();

        StylePropertyGrid();

        _problemsTitle.AutoSize = true;
        _problemsTitle.Font = Theme.Ui(9.5f, FontStyle.Bold);
        _problemsTitle.ForeColor = Theme.Navy;
        _problemsTitle.Text = "Problems";
        _problemsTitle.Dock = DockStyle.Top;
        _problemsTitle.Padding = new Padding(0, 8, 0, 4);

        _problems.AutoSize = true;
        _problems.Font = Theme.Ui(9f);
        _problems.ForeColor = Theme.Ink;
        _problems.Dock = DockStyle.Top;
        _problems.MaximumSize = new Size(480, 160);
        _problems.Text = "Select a row to see the certificate chain, thumbprints, and any problems in plain language.";

        _cer = Theme.Button("Export .cer", primary: false);
        _pem = Theme.Button("Export .pem", primary: false);
        _copy = Theme.Button("Copy details", primary: false);
        _cer.Click += (_, _) => ExportRequested?.Invoke(this, new ExportCertEventArgs(SelectedCertificate, ".cer"));
        _pem.Click += (_, _) => ExportRequested?.Invoke(this, new ExportCertEventArgs(SelectedCertificate, ".pem"));
        _copy.Click += (_, _) =>
        {
            if (_rawText.Length > 0)
                Clipboard.SetText(_rawText);
        };

        var buttons = new FlowLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = false,
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.LeftToRight,
            Margin = new Padding(0),
            Padding = new Padding(0, 4, 0, 0),
            BackColor = Color.White
        };
        buttons.Controls.Add(_cer);
        buttons.Controls.Add(_pem);
        buttons.Controls.Add(_copy);

        var header = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            ColumnCount = 2,
            BackColor = Color.White,
            Padding = new Padding(8, 4, 8, 0)
        };
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        header.Controls.Add(_title, 0, 0);
        header.Controls.Add(buttons, 1, 0);

        var chainHost = new Panel { Dock = DockStyle.Fill, BackColor = Color.White, Padding = new Padding(8, 0, 4, 8) };
        var chainLabel = new Label
        {
            Text = "Chain",
            AutoSize = true,
            Dock = DockStyle.Top,
            Font = Theme.Ui(9.5f, FontStyle.Bold),
            ForeColor = Theme.Navy,
            Padding = new Padding(4, 4, 0, 6)
        };
        chainHost.Controls.Add(_chain);
        chainHost.Controls.Add(chainLabel);

        var problemHost = new Panel { Dock = DockStyle.Fill, BackColor = Color.White, Padding = new Padding(2, 0, 4, 0) };
        problemHost.Controls.Add(_problems);
        problemHost.Controls.Add(_problemsTitle);

        _right.Dock = DockStyle.Fill;
        _right.ColumnCount = 1;
        _right.RowCount = 2;
        _right.BackColor = Color.White;
        _right.Padding = new Padding(4, 0, 8, 8);
        _right.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        _right.RowStyles.Add(new RowStyle(SizeType.Absolute, 88));
        _right.Controls.Add(_properties, 0, 0);
        _right.Controls.Add(problemHost, 0, 1);

        _split.Orientation = Orientation.Vertical;
        _split.Dock = DockStyle.Fill;
        _split.SplitterWidth = 6;
        _split.BackColor = Theme.Line;
        _split.Panel1.BackColor = Color.White;
        _split.Panel2.BackColor = Color.White;
        _split.Panel1.Controls.Add(chainHost);
        _split.Panel2.Controls.Add(_right);

        Controls.Add(_split);
        Controls.Add(header);
        ShowResult(null);
        FontChanged += (_, _) => ScaleChain();
        ScaleChain();
    }

    public event EventHandler<ExportCertEventArgs>? ExportRequested;

    public CertificateSummary? SelectedCertificate
        => _chain.SelectedIndex >= 0 && _chain.SelectedIndex < _links.Count
            ? _links[_chain.SelectedIndex].Certificate
            : null;

    public void ShowResult(EndpointCheckResult? result)
    {
        _result = result;
        _links = result?.Chain ?? Array.Empty<ChainLink>();
        _chain.BeginUpdate();
        _chain.Items.Clear();
        for (var i = 0; i < _links.Count; i++)
            _chain.Items.Add(ChainLabel(_links[i].Certificate, i, _links.Count));
        _chain.EndUpdate();
        MeasureChain();
        if (_chain.Items.Count > 0)
            _chain.SelectedIndex = 0;
        else
            FillProperties(null, 0);

        _rawText = result is null ? "" : DetailTextBuilder.Build(result);
        _title.Text = result is null
            ? "Certificate details"
            : result.Port > 0 ? $"{result.Host}:{result.Port}" : result.SubjectCn;
        _problems.Text = ProblemText(result);
        UpdateExportState();
        PlaceChainSplit();
        LayoutProblems();
    }

    protected override void OnDpiChangedAfterParent(EventArgs e)
    {
        base.OnDpiChangedAfterParent(e);
        ScaleChain();
        MeasureChain();
        PlaceChainSplit();
        SizePropertyRows();
    }

    protected override void OnResize(EventArgs e)
    {
        base.OnResize(e);
        var titleWidth = Math.Max(180, ClientSize.Width - 420);
        _title.MaximumSize = new Size(titleWidth, 64);
        PlaceChainSplit();
        LayoutProblems();
        SizePropertyRows();
    }

    private void LayoutProblems()
    {
        var width = Math.Max(220, _right.ClientSize.Width - 24);
        _problems.MaximumSize = new Size(width, 220);
        var textHeight = TextRenderer.MeasureText(
            _problems.Text,
            _problems.Font,
            new Size(width, 220),
            TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPrefix).Height;
        var height = Math.Clamp(textHeight + 28, 48, 88);
        if (_right.RowStyles.Count > 1)
        {
            _right.RowStyles[1].SizeType = SizeType.Absolute;
            _right.RowStyles[1].Height = height;
        }
    }

    private void StylePropertyGrid()
    {
        _properties.Dock = DockStyle.Fill;
        _properties.ReadOnly = true;
        _properties.AllowUserToAddRows = false;
        _properties.AllowUserToDeleteRows = false;
        _properties.AllowUserToResizeRows = false;
        _properties.AllowUserToResizeColumns = false;
        _properties.AllowUserToOrderColumns = false;
        _properties.RowHeadersVisible = false;
        _properties.ColumnHeadersVisible = true;
        _properties.MultiSelect = false;
        _properties.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        _properties.BackgroundColor = Color.White;
        _properties.BorderStyle = BorderStyle.None;
        _properties.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
        _properties.GridColor = Theme.Line;
        _properties.EnableHeadersVisualStyles = false;
        _properties.ScrollBars = ScrollBars.Vertical;
        _properties.ShowCellToolTips = true;
        _properties.AutoGenerateColumns = false;
        _properties.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None;
        _properties.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None;
        _properties.Font = Theme.Ui(9f);
        _properties.ColumnHeadersDefaultCellStyle.BackColor = Theme.HeaderCell;
        _properties.ColumnHeadersDefaultCellStyle.ForeColor = Theme.Ink;
        _properties.ColumnHeadersDefaultCellStyle.SelectionBackColor = Theme.HeaderCell;
        _properties.ColumnHeadersDefaultCellStyle.SelectionForeColor = Theme.Ink;
        _properties.ColumnHeadersDefaultCellStyle.Font = Theme.Ui(9f, FontStyle.Bold);
        _properties.ColumnHeadersDefaultCellStyle.WrapMode = DataGridViewTriState.False;
        _properties.ColumnHeadersDefaultCellStyle.Padding = new Padding(6, 0, 6, 0);
        _properties.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
        _properties.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single;
        _properties.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
        _properties.DefaultCellStyle.Alignment = DataGridViewContentAlignment.TopLeft;
        _properties.DefaultCellStyle.Padding = new Padding(6, 2, 6, 2);
        _properties.DefaultCellStyle.ForeColor = Theme.Ink;
        _properties.DefaultCellStyle.BackColor = Color.White;
        _properties.DefaultCellStyle.SelectionForeColor = Theme.Ink;
        _properties.DefaultCellStyle.SelectionBackColor = Color.FromArgb(240, 253, 250);
        _properties.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(248, 250, 252);
        _properties.AlternatingRowsDefaultCellStyle.SelectionBackColor = Color.FromArgb(240, 253, 250);
        _properties.AlternatingRowsDefaultCellStyle.SelectionForeColor = Theme.Ink;

        var propertyWidth = TextRenderer.MeasureText("TLS version", _properties.Font).Width + 28;
        var headerWidth = TextRenderer.MeasureText("Property", _properties.ColumnHeadersDefaultCellStyle.Font).Width + 28;
        _properties.Columns.Add(new DataGridViewTextBoxColumn
        {
            Name = "Property",
            HeaderText = "Property",
            MinimumWidth = Math.Max(propertyWidth, headerWidth),
            Width = Math.Max(propertyWidth, headerWidth),
            SortMode = DataGridViewColumnSortMode.NotSortable
        });
        _properties.Columns.Add(new DataGridViewTextBoxColumn
        {
            Name = "Value",
            HeaderText = "Value",
            MinimumWidth = TextRenderer.MeasureText("Value", _properties.ColumnHeadersDefaultCellStyle.Font).Width + 28,
            AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill,
            SortMode = DataGridViewColumnSortMode.NotSortable,
            DefaultCellStyle = new DataGridViewCellStyle { WrapMode = DataGridViewTriState.True }
        });
        var headerHeight = TextRenderer.MeasureText("Ag", _properties.ColumnHeadersDefaultCellStyle.Font).Height + 12;
        _properties.ColumnHeadersHeight = Math.Max(28, headerHeight);
        foreach (var name in PropertyNames)
        {
            var index = _properties.Rows.Add(name, "");
            _properties.Rows[index].Cells[1].ToolTipText = "";
        }
    }

    private void ShowSelectedLink()
    {
        var index = _chain.SelectedIndex;
        var certificate = index >= 0 && index < _links.Count ? _links[index].Certificate : null;
        FillProperties(certificate, index);
        UpdateExportState();
    }

    private void FillProperties(CertificateSummary? certificate, int index)
    {
        var values = certificate is null
            ? PropertyNames.Select(_ => "").ToArray()
            : new[]
            {
                certificate.Subject,
                certificate.Issuer,
                ReportText.Date(certificate.NotBefore),
                ReportText.Date(certificate.NotAfter),
                ReportText.Days(DaysFor(certificate, index)),
                string.Join(", ", certificate.Names),
                certificate.KeyDescription,
                certificate.SignatureAlgorithm,
                ReportText.Thumbprint(certificate.ThumbprintSha1),
                ReportText.Thumbprint(certificate.ThumbprintSha256),
                _result?.TlsVersion ?? ""
            };

        for (var i = 0; i < PropertyNames.Length && i < _properties.Rows.Count; i++)
        {
            _properties.Rows[i].Cells[1].Value = values[i];
            _properties.Rows[i].Cells[1].ToolTipText = values[i];
        }

        SizePropertyRows();
        _properties.ClearSelection();
    }

    private int? DaysFor(CertificateSummary certificate, int index)
    {
        if (index == 0 && _result?.DaysLeft is int days)
            return days;
        return (int)Math.Floor((certificate.NotAfter - DateTimeOffset.UtcNow).TotalDays);
    }

    private void SizePropertyRows()
    {
        if (_properties.Columns.Count < 2 || _properties.ClientSize.Width < 40)
            return;
        var valueWidth = Math.Max(80, _properties.ClientSize.Width - _properties.Columns[0].Width - 8);
        var flags = TextFormatFlags.WordBreak | TextFormatFlags.TextBoxControl | TextFormatFlags.NoPrefix;
        foreach (DataGridViewRow row in _properties.Rows)
        {
            var text = row.Cells[1].Value?.ToString();
            if (string.IsNullOrEmpty(text))
            {
                row.Height = Math.Max(24, _properties.Font.Height + 12);
                continue;
            }

            var size = TextRenderer.MeasureText(text, _properties.Font, new Size(valueWidth, int.MaxValue), flags);
            row.Height = Math.Max(_properties.Font.Height + 8, size.Height + 6);
        }
    }

    private void DrawChainItem(object? sender, DrawItemEventArgs e)
    {
        if (e.Index < 0)
            return;
        var selected = (e.State & DrawItemState.Selected) == DrawItemState.Selected;
        var back = selected ? Color.FromArgb(204, 251, 241) : Color.White;
        var fore = selected ? Theme.TealDark : Theme.Ink;
        using var brush = new SolidBrush(back);
        e.Graphics.FillRectangle(brush, e.Bounds);
        var text = _chain.Items[e.Index]?.ToString() ?? "";
        var bounds = new Rectangle(e.Bounds.X + 8, e.Bounds.Y, Math.Max(1, e.Bounds.Width - 10), e.Bounds.Height);
        TextRenderer.DrawText(
            e.Graphics,
            text,
            e.Font ?? Font,
            bounds,
            fore,
            TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding);
    }

    private void ScaleChain()
    {
        var height = TextRenderer.MeasureText("Mg", _chain.Font).Height + 10;
        _chain.ItemHeight = Math.Max(22, height);
    }

    private void MeasureChain()
    {
        _chainTextWidth = 160;
        foreach (var item in _chain.Items)
        {
            var text = item?.ToString() ?? "";
            var width = TextRenderer.MeasureText(text, _chain.Font, Size.Empty, TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Width;
            _chainTextWidth = Math.Max(_chainTextWidth, width + 28);
        }
    }

    private void PlaceChainSplit()
    {
        if (_split.Width < 200 || _split.Height < 80)
            return;
        try
        {
            _split.Panel1MinSize = 0;
            _split.Panel2MinSize = 0;
            var room = _split.Width - _split.SplitterWidth;
            var wanted = Math.Max(220, _chainTextWidth + 16);
            var distance = Math.Min(wanted, Math.Max(180, room / 2));
            var max = room - 220;
            if (max > 160)
                _split.SplitterDistance = Math.Clamp(distance, 160, max);
        }
        catch (InvalidOperationException)
        {
        }
    }

    private void UpdateExportState()
    {
        var enabled = SelectedCertificate?.RawData.Length > 0;
        _cer.Enabled = enabled;
        _pem.Enabled = enabled;
        _copy.Enabled = _rawText.Length > 0;
    }

    private static string ChainLabel(CertificateSummary certificate, int index, int count)
    {
        var role = certificate.IsCertificateAuthority && certificate.SelfSigned
            ? "Root"
            : certificate.IsCertificateAuthority
                ? index == count - 1 ? "Root" : "Intermediate"
                : index == 0 ? "Leaf" : "Certificate";
        var name = string.IsNullOrWhiteSpace(certificate.SubjectCn) ? certificate.Subject : certificate.SubjectCn;
        return $"{role} — {name}";
    }

    private static string ProblemText(EndpointCheckResult? result)
    {
        if (result is null)
            return "Select a row to see the certificate chain, thumbprints, and any problems in plain language.";
        if (result.Problems.Count > 0)
            return string.Join(Environment.NewLine + Environment.NewLine, result.Problems);
        if (!string.IsNullOrWhiteSpace(result.Error))
            return result.Error;
        return "No problems.";
    }
}

internal sealed class ExportCertEventArgs : EventArgs
{
    public ExportCertEventArgs(CertificateSummary? certificate, string extension)
    {
        Certificate = certificate;
        Extension = extension;
    }

    public CertificateSummary? Certificate { get; }
    public string Extension { get; }
}
