using CertScope.Core.Models;

namespace CertScope.App;

internal static class Theme
{
    public static readonly Color Navy = Color.FromArgb(11, 37, 69);
    public static readonly Color Teal = Color.FromArgb(13, 148, 136);
    public static readonly Color TealDark = Color.FromArgb(15, 118, 110);
    public static readonly Color Page = Color.FromArgb(241, 245, 249);
    public static readonly Color Ink = Color.FromArgb(15, 23, 42);
    public static readonly Color Muted = Color.FromArgb(71, 85, 105);
    public static readonly Color Line = Color.FromArgb(203, 213, 225);
    public static readonly Color HeaderCell = Color.FromArgb(226, 232, 240);

    private static FontFamily? _family;

    public static Font Ui(float size, FontStyle style = FontStyle.Regular)
    {
        _family ??= ChooseFamily();
        return new Font(_family, size, style, GraphicsUnit.Point);
    }

    public static (Color Fore, Color Back) StatusColors(CheckStatus status, bool critical) => status switch
    {
        CheckStatus.Ok => (Color.FromArgb(6, 95, 70), Color.FromArgb(209, 250, 229)),
        CheckStatus.Expiring when critical => (Color.FromArgb(185, 28, 28), Color.FromArgb(255, 228, 214)),
        CheckStatus.Expiring => (Color.FromArgb(146, 64, 14), Color.FromArgb(254, 243, 199)),
        CheckStatus.Expired => (Color.FromArgb(153, 27, 27), Color.FromArgb(254, 226, 226)),
        CheckStatus.Error => (Color.FromArgb(71, 85, 105), Color.FromArgb(226, 232, 240)),
        _ => (Muted, Color.White)
    };

    public static Button Button(string text, bool primary)
    {
        var button = new TealButton
        {
            Text = text,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Margin = new Padding(0, 0, 8, 8),
            Font = Ui(9f),
            Cursor = Cursors.Hand,
            ForeColor = primary ? Color.White : TealDark,
            BackColor = primary ? Teal : Color.White
        };
        return button;
    }

    public static void StyleGrid(DataGridView grid)
    {
        grid.Dock = DockStyle.Fill;
        grid.ReadOnly = true;
        grid.AllowUserToAddRows = false;
        grid.AllowUserToDeleteRows = false;
        grid.AllowUserToResizeRows = false;
        grid.AllowUserToOrderColumns = true;
        grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        grid.MultiSelect = true;
        grid.RowHeadersVisible = false;
        grid.ColumnHeadersVisible = true;
        grid.AutoGenerateColumns = false;
        grid.BackgroundColor = Color.White;
        grid.BorderStyle = BorderStyle.None;
        grid.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
        grid.GridColor = Line;
        grid.EnableHeadersVisualStyles = false;
        grid.ColumnHeadersDefaultCellStyle.BackColor = HeaderCell;
        grid.ColumnHeadersDefaultCellStyle.ForeColor = Ink;
        grid.ColumnHeadersDefaultCellStyle.SelectionBackColor = HeaderCell;
        grid.ColumnHeadersDefaultCellStyle.SelectionForeColor = Ink;
        grid.ColumnHeadersDefaultCellStyle.Font = Ui(9f, FontStyle.Bold);
        grid.ColumnHeadersDefaultCellStyle.WrapMode = DataGridViewTriState.False;
        grid.ColumnHeadersDefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleLeft;
        grid.ColumnHeadersDefaultCellStyle.Padding = new Padding(8, 0, 8, 0);
        grid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
        grid.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single;
        grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None;
        grid.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.None;
        grid.DefaultCellStyle.WrapMode = DataGridViewTriState.False;
        grid.DefaultCellStyle.Alignment = DataGridViewContentAlignment.MiddleLeft;
        grid.DefaultCellStyle.Padding = new Padding(8, 0, 8, 0);
        grid.DefaultCellStyle.SelectionBackColor = Navy;
        grid.DefaultCellStyle.SelectionForeColor = Color.White;
        grid.DefaultCellStyle.ForeColor = Ink;
        grid.AlternatingRowsDefaultCellStyle.BackColor = Color.FromArgb(248, 250, 252);
        grid.ScrollBars = ScrollBars.Both;
        grid.ShowCellToolTips = true;
        typeof(DataGridView).GetProperty("DoubleBuffered", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic)
            ?.SetValue(grid, true);
    }

    public static void AddColumn(DataGridView grid, string name, string header, int width)
    {
        var headerWidth = HeaderWidth(grid, header);
        grid.Columns.Add(new DataGridViewTextBoxColumn
        {
            Name = name,
            DataPropertyName = name,
            HeaderText = header,
            MinimumWidth = headerWidth,
            Width = Math.Max(width, headerWidth),
            SortMode = DataGridViewColumnSortMode.Programmatic,
            AutoSizeMode = DataGridViewAutoSizeColumnMode.None,
            ToolTipText = header
        });
    }

    public static void FitColumns(DataGridView grid, params string[] packedNames)
    {
        grid.ColumnHeadersVisible = true;
        var headerFont = grid.ColumnHeadersDefaultCellStyle.Font ?? grid.Font;
        var cellFont = grid.DefaultCellStyle.Font ?? grid.Font;
        using var bold = new Font(cellFont, FontStyle.Bold);
        var headerHeight = TextRenderer.MeasureText("Ag", headerFont, Size.Empty, TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Height + 14;
        var rowHeight = TextRenderer.MeasureText("Ag", bold, Size.Empty, TextFormatFlags.SingleLine | TextFormatFlags.NoPadding).Height + 12;
        grid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.DisableResizing;
        grid.ColumnHeadersHeight = Math.Max(28, headerHeight);
        grid.RowTemplate.Height = Math.Max(24, rowHeight);

        var columns = grid.Columns.Cast<DataGridViewColumn>().ToList();
        var headerWidths = new Dictionary<string, int>(StringComparer.Ordinal);
        var contentWidths = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var column in columns)
        {
            var headerWidth = HeaderWidth(grid, column.HeaderText);
            var contentWidth = headerWidth;
            try
            {
                headerWidth = Math.Max(headerWidth, column.GetPreferredWidth(DataGridViewAutoSizeColumnMode.ColumnHeader, true));
                contentWidth = Math.Max(headerWidth, column.GetPreferredWidth(DataGridViewAutoSizeColumnMode.AllCellsExceptHeader, true));
            }
            catch (InvalidOperationException)
            {
                contentWidth = headerWidth;
            }

            headerWidths[column.Name] = headerWidth;
            contentWidths[column.Name] = contentWidth;
            column.AutoSizeMode = DataGridViewAutoSizeColumnMode.None;
        }

        var packedSet = new HashSet<string>(packedNames, StringComparer.Ordinal);
        var packed = packedSet.Count == 0
            ? columns
            : columns.Where(column => packedSet.Contains(column.Name)).ToList();
        var overflow = packedSet.Count == 0
            ? new List<DataGridViewColumn>()
            : columns.Where(column => !packedSet.Contains(column.Name)).ToList();

        foreach (var column in overflow)
        {
            var cap = column.Name == "Sans" ? 220 : 240;
            ApplyWidth(column, headerWidths[column.Name], Math.Max(headerWidths[column.Name], Math.Min(contentWidths[column.Name], cap)));
        }

        var available = grid.ClientSize.Width;
        var desired = new Dictionary<string, int>(StringComparer.Ordinal);
        foreach (var column in packed)
        {
            var cap = column.Name switch
            {
                "Host" => 200,
                "SubjectCn" => 210,
                "Issuer" => 210,
                "Error" => 300,
                "Thumbprint" => 240,
                _ => contentWidths[column.Name]
            };
            desired[column.Name] = Math.Max(headerWidths[column.Name], Math.Min(contentWidths[column.Name], Math.Max(cap, headerWidths[column.Name])));
        }

        if (available >= 300 && desired.Count > 0)
        {
            var flex = new[] { "Error", "SubjectCn", "Issuer", "Host", "Thumbprint", "Sans" };
            if (desired.Values.Sum() <= available)
            {
                var leftover = available - desired.Values.Sum();
                var targets = packed.Where(column => flex.Contains(column.Name, StringComparer.Ordinal)).ToList();
                if (targets.Count == 0)
                    targets = packed;
                var share = leftover / targets.Count;
                var remainder = leftover % targets.Count;
                for (var i = 0; i < targets.Count; i++)
                    desired[targets[i].Name] += share + (i < remainder ? 1 : 0);
            }
            else
            {
                var guard = 0;
                while (desired.Values.Sum() > available && guard++ < 20000)
                {
                    var shrunk = false;
                    foreach (var name in flex)
                    {
                        if (!desired.TryGetValue(name, out var width) || width <= headerWidths[name])
                            continue;
                        desired[name] = width - 1;
                        shrunk = true;
                        if (desired.Values.Sum() <= available)
                            break;
                    }

                    if (!shrunk)
                        break;
                }
            }
        }

        foreach (var column in packed)
            ApplyWidth(column, headerWidths[column.Name], desired[column.Name]);

        foreach (DataGridViewRow row in grid.Rows)
            row.Height = grid.RowTemplate.Height;
    }

    private static void ApplyWidth(DataGridViewColumn column, int headerWidth, int width)
    {
        column.MinimumWidth = 5;
        column.Width = Math.Max(5, width);
        column.MinimumWidth = Math.Min(headerWidth, column.Width);
    }

    private static int HeaderWidth(DataGridView grid, string header)
    {
        var font = grid.ColumnHeadersDefaultCellStyle.Font ?? grid.Font;
        var text = TextRenderer.MeasureText(header, font, Size.Empty, TextFormatFlags.SingleLine | TextFormatFlags.NoPadding);
        return text.Width + 36;
    }

    private static FontFamily ChooseFamily()
    {
        try
        {
            foreach (var name in new[] { "Segoe UI", "Liberation Sans", "Tahoma" })
            {
                var match = FontFamily.Families.FirstOrDefault(family => family.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
                if (match is not null)
                    return match;
            }
        }
        catch (ArgumentException)
        {
        }

        return SystemFonts.MessageBoxFont?.FontFamily ?? FontFamily.GenericSansSerif;
    }
}

internal sealed class TealButton : Button
{
    private const int WmNcPaint = 0x0085;

    public TealButton()
    {
        FlatStyle = FlatStyle.Flat;
        FlatAppearance.BorderSize = 0;
        UseVisualStyleBackColor = false;
        SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        UpdateStyles();
    }

    public override Size GetPreferredSize(Size proposedSize)
    {
        var text = TextRenderer.MeasureText(Text, Font, Size.Empty, TextFormatFlags.SingleLine | TextFormatFlags.NoPadding);
        return new Size(text.Width + 28, Math.Max(30, text.Height + 14));
    }

    protected override void OnPaint(PaintEventArgs e)
    {
        var bounds = ClientRectangle;
        var fill = Enabled ? BackColor : Color.FromArgb(241, 245, 249);
        var border = Enabled ? Theme.Teal : Theme.Line;
        var foreground = Enabled ? ForeColor : Theme.Muted;
        using var brush = new SolidBrush(fill);
        e.Graphics.FillRectangle(brush, bounds);
        using var pen = new Pen(border);
        e.Graphics.DrawRectangle(pen, 0, 0, Math.Max(0, bounds.Width - 1), Math.Max(0, bounds.Height - 1));
        var textBounds = Rectangle.Inflate(bounds, -8, -2);
        TextRenderer.DrawText(
            e.Graphics,
            Text,
            Font,
            textBounds,
            foreground,
            TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.SingleLine | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == WmNcPaint)
            return;
        base.WndProc(ref m);
    }
}
