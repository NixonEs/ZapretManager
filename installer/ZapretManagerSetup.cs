using System;
using System.Collections;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Web.Script.Serialization;
using System.Windows.Forms;

namespace ZapretManagerSetup
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            if (args != null)
            {
                for (int i = 0; i < args.Length; i++)
                {
                    if (string.Equals(args[i], "--version", StringComparison.OrdinalIgnoreCase))
                    {
                        Console.WriteLine("ZapretManager-Setup 1.0");
                        return 0;
                    }
                }
            }

            // Enforce TLS 1.2 on .NET Framework 4.x before any HTTPS request.
            ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072;

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new SetupForm());
            return 0;
        }
    }

    internal sealed class ReleaseAsset
    {
        public string Name;
        public string DownloadUrl;
        public long Size;
    }

    internal sealed class ReleaseInfo
    {
        public string TagName;
        public ReleaseAsset ZipAsset;
        public ReleaseAsset ChecksumAsset;
    }

    internal sealed class DarkProgressBar : Control
    {
        private int _minimum;
        private int _maximum = 100;
        private int _value;
        private bool _indeterminate;
        private Color _trackColor = Color.FromArgb(0x16, 0x1B, 0x26);
        private Color _borderColor = Color.FromArgb(0x28, 0x33, 0x47);
        private Color _fillColor = Color.FromArgb(0x3B, 0x7B, 0xFF);
        private float _marqueeOffset;
        private System.Windows.Forms.Timer _timer;

        public DarkProgressBar()
        {
            SetStyle(ControlStyles.AllPaintingInWmPaint |
                     ControlStyles.OptimizedDoubleBuffer |
                     ControlStyles.ResizeRedraw |
                     ControlStyles.UserPaint, true);
            _timer = new System.Windows.Forms.Timer();
            _timer.Interval = 30;
            _timer.Tick += OnMarqueeTick;
        }

        public int Minimum
        {
            get { return _minimum; }
            set { _minimum = value; Invalidate(); }
        }

        public int Maximum
        {
            get { return _maximum; }
            set { _maximum = value > _minimum ? value : _minimum + 1; Invalidate(); }
        }

        public int Value
        {
            get { return _value; }
            set
            {
                int clamped = value;
                if (clamped < _minimum) clamped = _minimum;
                if (clamped > _maximum) clamped = _maximum;
                if (_value != clamped)
                {
                    _value = clamped;
                    Invalidate();
                }
            }
        }

        public bool Indeterminate
        {
            get { return _indeterminate; }
            set
            {
                if (_indeterminate == value) return;
                _indeterminate = value;
                if (_indeterminate)
                {
                    _marqueeOffset = 0f;
                    _timer.Start();
                }
                else
                {
                    _timer.Stop();
                }
                Invalidate();
            }
        }

        public Color FillColor
        {
            get { return _fillColor; }
            set { _fillColor = value; Invalidate(); }
        }

        private void OnMarqueeTick(object sender, EventArgs e)
        {
            _marqueeOffset += 0.035f;
            if (_marqueeOffset > 1.3f)
            {
                _marqueeOffset = -0.3f;
            }
            Invalidate();
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;

            Rectangle rect = new Rectangle(0, 0, Width - 1, Height - 1);
            int radius = Math.Min(Height / 2, 5);

            using (GraphicsPath trackPath = CreateRoundRect(rect, radius))
            using (SolidBrush trackBrush = new SolidBrush(_trackColor))
            using (Pen borderPen = new Pen(_borderColor, 1f))
            {
                g.FillPath(trackBrush, trackPath);
                g.SetClip(trackPath);

                if (_indeterminate)
                {
                    int barWidth = Math.Max(40, (int)(Width * 0.28f));
                    int barX = (int)(_marqueeOffset * Width) - barWidth / 2;
                    Rectangle barRect = new Rectangle(barX, 0, barWidth, Height);
                    using (SolidBrush fillBrush = new SolidBrush(_fillColor))
                    {
                        g.FillRectangle(fillBrush, barRect);
                    }
                }
                else
                {
                    float range = (float)(_maximum - _minimum);
                    float ratio = range > 0f ? (_value - _minimum) / range : 0f;
                    int fillWidth = (int)Math.Round(Width * ratio);
                    if (fillWidth > 0)
                    {
                        Rectangle fillRect = new Rectangle(0, 0, fillWidth, Height);
                        using (SolidBrush fillBrush = new SolidBrush(_fillColor))
                        {
                            g.FillRectangle(fillBrush, fillRect);
                        }
                    }
                }

                g.ResetClip();
                g.DrawPath(borderPen, trackPath);
            }
        }

        private static GraphicsPath CreateRoundRect(Rectangle rect, int radius)
        {
            GraphicsPath path = new GraphicsPath();
            int d = radius * 2;
            if (d <= 0 || rect.Width <= d || rect.Height <= d)
            {
                path.AddRectangle(rect);
                return path;
            }
            path.AddArc(rect.X, rect.Y, d, d, 180, 90);
            path.AddArc(rect.Right - d, rect.Y, d, d, 270, 90);
            path.AddArc(rect.Right - d, rect.Bottom - d, d, d, 0, 90);
            path.AddArc(rect.X, rect.Bottom - d, d, d, 90, 90);
            path.CloseFigure();
            return path;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing && _timer != null)
            {
                _timer.Stop();
                _timer.Dispose();
                _timer = null;
            }
            base.Dispose(disposing);
        }
    }

    internal sealed class SetupForm : Form
    {
        private const string LatestReleaseApiUrl = "https://api.github.com/repos/NixonEs/ZapretManager/releases/latest";
        private const string UserAgent = "ZapretManager-Setup/1.0";
        private const int MaxRedirects = 5;
        private const long MaxChecksumBytes = 1024 * 1024;
        private const int DwmUseImmersiveDarkMode = 20;

        private static readonly HashSet<string> TrustedHosts = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
            "api.github.com"
        };

        private static readonly Color ColorBg = Color.FromArgb(0x0E, 0x11, 0x17);
        private static readonly Color ColorSurface = Color.FromArgb(0x16, 0x1B, 0x26);
        private static readonly Color ColorBorder = Color.FromArgb(0x28, 0x33, 0x47);
        private static readonly Color ColorAccent = Color.FromArgb(0x3B, 0x7B, 0xFF);
        private static readonly Color ColorAccentHover = Color.FromArgb(0x4F, 0x8B, 0xFF);
        private static readonly Color ColorText = Color.FromArgb(0xE6, 0xEA, 0xF2);
        private static readonly Color ColorMuted = Color.FromArgb(0x8E, 0x98, 0xAC);
        private static readonly Color ColorSuccess = Color.FromArgb(0x22, 0xC5, 0x5E);
        private static readonly Color ColorError = Color.FromArgb(0xEF, 0x44, 0x44);

        private readonly Label _titleLabel;
        private readonly Label _subtitleLabel;
        private readonly Label _statusLabel;
        private readonly Label _detailLabel;
        private readonly DarkProgressBar _progressBar;
        private readonly CheckBox _chkDesktopShortcut;
        private readonly CheckBox _chkLaunchAfter;
        private readonly Button _btnInstall;
        private readonly Button _btnClose;

        private volatile bool _isInstalling;
        private volatile bool _isExtracting;
        private volatile bool _cancelRequested;
        private bool _installSucceeded;
        private string _installedExePath;

        [DllImport("dwmapi.dll", PreserveSig = true)]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int attrValue, int attrSize);

        public SetupForm()
        {
            AutoScaleMode = AutoScaleMode.Dpi;
            AutoScaleDimensions = new SizeF(96F, 96F);
            ClientSize = new Size(480, 290);
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            BackColor = ColorBg;
            ForeColor = ColorText;
            Text = "Установка ZapretManager";
            Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);

            try
            {
                Icon exeIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
                if (exeIcon != null)
                {
                    Icon = exeIcon;
                }
            }
            catch
            {
                // Keep default icon if extraction fails.
            }

            Panel accentBar = new Panel();
            accentBar.BackColor = ColorAccent;
            accentBar.Location = new Point(0, 0);
            accentBar.Size = new Size(480, 3);
            accentBar.Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right;
            Controls.Add(accentBar);

            _titleLabel = new Label();
            _titleLabel.Text = "Установка ZapretManager";
            _titleLabel.Font = new Font("Segoe UI", 16f, FontStyle.Bold);
            _titleLabel.ForeColor = ColorText;
            _titleLabel.BackColor = Color.Transparent;
            _titleLabel.Location = new Point(24, 22);
            _titleLabel.Size = new Size(432, 32);
            Controls.Add(_titleLabel);

            _subtitleLabel = new Label();
            _subtitleLabel.Text = "Онлайн-установщик • ставит в %LOCALAPPDATA%\\ZapretManager (вне OneDrive)";
            _subtitleLabel.Font = new Font("Segoe UI", 8.5f, FontStyle.Regular);
            _subtitleLabel.ForeColor = ColorMuted;
            _subtitleLabel.BackColor = Color.Transparent;
            _subtitleLabel.Location = new Point(25, 56);
            _subtitleLabel.Size = new Size(432, 22);
            Controls.Add(_subtitleLabel);

            Panel card = new Panel();
            card.BackColor = ColorSurface;
            card.Location = new Point(24, 88);
            card.Size = new Size(432, 82);
            card.Paint += delegate(object sender, PaintEventArgs e)
            {
                using (Pen p = new Pen(ColorBorder, 1f))
                {
                    e.Graphics.DrawRectangle(p, 0, 0, card.Width - 1, card.Height - 1);
                }
            };
            Controls.Add(card);

            _statusLabel = new Label();
            _statusLabel.Text = "Готово к установке";
            _statusLabel.Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);
            _statusLabel.ForeColor = ColorText;
            _statusLabel.BackColor = Color.Transparent;
            _statusLabel.Location = new Point(14, 12);
            _statusLabel.Size = new Size(404, 22);
            _statusLabel.AutoEllipsis = true;
            card.Controls.Add(_statusLabel);

            _progressBar = new DarkProgressBar();
            _progressBar.Location = new Point(14, 40);
            _progressBar.Size = new Size(404, 10);
            _progressBar.Minimum = 0;
            _progressBar.Maximum = 1000;
            _progressBar.Value = 0;
            card.Controls.Add(_progressBar);

            _detailLabel = new Label();
            _detailLabel.Text = "Будет загружена последняя версия с GitHub Releases и проверен SHA-256.";
            _detailLabel.Font = new Font("Segoe UI", 8f, FontStyle.Regular);
            _detailLabel.ForeColor = ColorMuted;
            _detailLabel.BackColor = Color.Transparent;
            _detailLabel.Location = new Point(14, 56);
            _detailLabel.Size = new Size(404, 18);
            _detailLabel.AutoEllipsis = true;
            card.Controls.Add(_detailLabel);

            _chkDesktopShortcut = new CheckBox();
            _chkDesktopShortcut.Text = "Ярлык на рабочем столе";
            _chkDesktopShortcut.Checked = true;
            _chkDesktopShortcut.ForeColor = ColorText;
            _chkDesktopShortcut.BackColor = Color.Transparent;
            _chkDesktopShortcut.Location = new Point(25, 182);
            _chkDesktopShortcut.Size = new Size(210, 24);
            _chkDesktopShortcut.FlatStyle = FlatStyle.Standard;
            Controls.Add(_chkDesktopShortcut);

            _chkLaunchAfter = new CheckBox();
            _chkLaunchAfter.Text = "Запустить после установки";
            _chkLaunchAfter.Checked = true;
            _chkLaunchAfter.ForeColor = ColorText;
            _chkLaunchAfter.BackColor = Color.Transparent;
            _chkLaunchAfter.Location = new Point(25, 206);
            _chkLaunchAfter.Size = new Size(230, 24);
            _chkLaunchAfter.FlatStyle = FlatStyle.Standard;
            Controls.Add(_chkLaunchAfter);

            _btnInstall = new Button();
            _btnInstall.Text = "Установить";
            _btnInstall.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
            _btnInstall.BackColor = ColorAccent;
            _btnInstall.ForeColor = Color.White;
            _btnInstall.FlatStyle = FlatStyle.Flat;
            _btnInstall.FlatAppearance.BorderSize = 0;
            _btnInstall.FlatAppearance.MouseOverBackColor = ColorAccentHover;
            _btnInstall.Location = new Point(216, 236);
            _btnInstall.Size = new Size(130, 36);
            _btnInstall.Cursor = Cursors.Hand;
            _btnInstall.Click += OnInstallClick;
            Controls.Add(_btnInstall);

            _btnClose = new Button();
            _btnClose.Text = "Закрыть";
            _btnClose.Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);
            _btnClose.BackColor = ColorSurface;
            _btnClose.ForeColor = ColorText;
            _btnClose.FlatStyle = FlatStyle.Flat;
            _btnClose.FlatAppearance.BorderColor = ColorBorder;
            _btnClose.FlatAppearance.BorderSize = 1;
            _btnClose.FlatAppearance.MouseOverBackColor = Color.FromArgb(0x21, 0x28, 0x38);
            _btnClose.Location = new Point(356, 236);
            _btnClose.Size = new Size(100, 36);
            _btnClose.Cursor = Cursors.Hand;
            _btnClose.Click += OnCloseClick;
            Controls.Add(_btnClose);

            AcceptButton = _btnInstall;
            CancelButton = _btnClose;
        }

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            try
            {
                int useDark = 1;
                DwmSetWindowAttribute(Handle, DwmUseImmersiveDarkMode, ref useDark, Marshal.SizeOf(typeof(int)));
            }
            catch
            {
                // Ignore on older Windows versions without DWM dark title bar support.
            }
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (_isInstalling && _isExtracting)
            {
                MessageBox.Show(
                    this,
                    "Пожалуйста, дождитесь завершения распаковки файлов.",
                    "Установка ZapretManager",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information);
                e.Cancel = true;
                return;
            }
            if (_isInstalling)
            {
                _cancelRequested = true;
            }
            base.OnFormClosing(e);
        }

        private void OnInstallClick(object sender, EventArgs e)
        {
            if (_isInstalling) return;

            if (_installSucceeded)
            {
                LaunchAppIfRequested();
                Close();
                return;
            }

            _isInstalling = true;
            _isExtracting = false;
            _cancelRequested = false;
            _btnInstall.Enabled = false;
            _chkDesktopShortcut.Enabled = false;
            _chkLaunchAfter.Enabled = false;
            _btnClose.Text = "Отмена";
            _progressBar.FillColor = ColorAccent;
            _progressBar.Value = 0;
            _progressBar.Indeterminate = true;
            _statusLabel.ForeColor = ColorText;
            _statusLabel.Text = "Поиск последней версии...";
            _detailLabel.Text = "Запрос к GitHub Releases API...";

            bool createDesktop = _chkDesktopShortcut.Checked;
            bool launchAfter = _chkLaunchAfter.Checked;

            Thread worker = new Thread(delegate()
            {
                RunInstallWorker(createDesktop, launchAfter);
            });
            worker.IsBackground = true;
            worker.Start();
        }

        private void OnCloseClick(object sender, EventArgs e)
        {
            if (_isInstalling && !_isExtracting)
            {
                _cancelRequested = true;
                _btnClose.Enabled = false;
                SetStatus("Отмена загрузки...", "Ожидание остановки...", ColorMuted);
                return;
            }
            Close();
        }

        private void RunOnUi(Action action)
        {
            if (IsDisposed || Disposing || !IsHandleCreated) return;
            try
            {
                BeginInvoke(action);
            }
            catch (ObjectDisposedException)
            {
            }
            catch (InvalidOperationException)
            {
            }
        }

        private void SetStatus(string status, string detail, Color statusColor)
        {
            RunOnUi(delegate()
            {
                _statusLabel.ForeColor = statusColor;
                _statusLabel.Text = status;
                if (detail != null)
                {
                    _detailLabel.Text = detail;
                }
            });
        }

        private void SetProgress(int valuePermille, bool indeterminate)
        {
            RunOnUi(delegate()
            {
                _progressBar.Indeterminate = indeterminate;
                if (!indeterminate)
                {
                    _progressBar.Value = valuePermille;
                }
            });
        }

        private void RunInstallWorker(bool createDesktopShortcut, bool launchAfter)
        {
            string tempDir = Path.Combine(
                Path.GetTempPath(),
                "ZapretManager-Setup-" + Guid.NewGuid().ToString("N"));
            string tempZipPath = Path.Combine(tempDir, "package.zip");
            string installDir = GetInstallDirectory();

            try
            {
                // Enforce TLS 1.2 on worker thread as well.
                ServicePointManager.SecurityProtocol = (SecurityProtocolType)3072;

                Directory.CreateDirectory(tempDir);

                ReleaseInfo release = FetchLatestRelease();
                EnsureNotCancelled();

                string versionText = string.IsNullOrEmpty(release.TagName) ? "последняя версия" : release.TagName;
                SetStatus(
                    string.Format("Загрузка SHA256SUMS.txt ({0})...", versionText),
                    release.ZipAsset.Name,
                    ColorText);

                string checksumText = DownloadText(release.ChecksumAsset.DownloadUrl, MaxChecksumBytes);
                string expectedHash = ParseExpectedSha256(checksumText, release.ZipAsset.Name);
                if (string.IsNullOrEmpty(expectedHash))
                {
                    throw new InvalidDataException(
                        string.Format("Контрольная сумма для '{0}' не найдена в SHA256SUMS.txt.", release.ZipAsset.Name));
                }

                EnsureNotCancelled();

                SetStatus(
                    string.Format("Скачивание {0}...", versionText),
                    release.ZipAsset.Name,
                    ColorText);
                SetProgress(0, false);

                DownloadFileWithProgress(release.ZipAsset.DownloadUrl, tempZipPath, release.ZipAsset.Size);
                EnsureNotCancelled();

                SetStatus("Проверка контрольной суммы SHA-256...", release.ZipAsset.Name, ColorText);
                SetProgress(0, true);

                string actualHash = ComputeFileSha256(tempZipPath);
                if (!ConstantTimeEqualsIgnoreCase(actualHash, expectedHash))
                {
                    throw new InvalidDataException(
                        "Ошибка проверки SHA-256: файл повреждён или не совпадает с официальным релизом.");
                }

                EnsureNotCancelled();

                _isExtracting = true;
                RunOnUi(delegate()
                {
                    _btnClose.Enabled = false;
                });

                SetStatus("Распаковка в %LOCALAPPDATA%\\ZapretManager...", "Сохранение пользовательских настроек...", ColorText);
                SetProgress(0, false);

                ExtractArchiveSafely(tempZipPath, installDir);

                SetStatus("Создание ярлыков...", "Меню «Пуск»" + (createDesktopShortcut ? " и рабочий стол" : ""), ColorText);
                string exePath = Path.Combine(installDir, "ZapretManager.exe");
                _installedExePath = exePath;

                if (File.Exists(exePath))
                {
                    CreateShortcuts(exePath, installDir, createDesktopShortcut);
                }

                _installSucceeded = true;
                _isExtracting = false;
                _isInstalling = false;

                RunOnUi(delegate()
                {
                    _progressBar.Indeterminate = false;
                    _progressBar.FillColor = ColorSuccess;
                    _progressBar.Value = 1000;
                    _statusLabel.ForeColor = ColorSuccess;
                    _statusLabel.Text = string.Format("Готово! Установлено: {0}", versionText);
                    _detailLabel.Text = installDir;
                    _btnInstall.Text = "Готово";
                    _btnInstall.Enabled = true;
                    _btnClose.Text = "Закрыть";
                    _btnClose.Enabled = true;

                    if (launchAfter && File.Exists(exePath))
                    {
                        LaunchExecutable(exePath, installDir);
                        Close();
                    }
                });
            }
            catch (OperationCanceledException)
            {
                _isExtracting = false;
                _isInstalling = false;
                RunOnUi(delegate()
                {
                    _progressBar.Indeterminate = false;
                    _progressBar.Value = 0;
                    _statusLabel.ForeColor = ColorMuted;
                    _statusLabel.Text = "Установка отменена";
                    _detailLabel.Text = "Временные файлы удалены.";
                    _btnInstall.Enabled = true;
                    _chkDesktopShortcut.Enabled = true;
                    _chkLaunchAfter.Enabled = true;
                    _btnClose.Text = "Закрыть";
                    _btnClose.Enabled = true;
                });
            }
            catch (Exception ex)
            {
                _isExtracting = false;
                _isInstalling = false;
                string message = ex.Message;
                RunOnUi(delegate()
                {
                    _progressBar.Indeterminate = false;
                    _progressBar.FillColor = ColorError;
                    _progressBar.Value = 1000;
                    _statusLabel.ForeColor = ColorError;
                    _statusLabel.Text = "Ошибка установки";
                    _detailLabel.Text = message;
                    _btnInstall.Enabled = true;
                    _chkDesktopShortcut.Enabled = true;
                    _chkLaunchAfter.Enabled = true;
                    _btnClose.Text = "Закрыть";
                    _btnClose.Enabled = true;
                    MessageBox.Show(
                        this,
                        message,
                        "Ошибка установки ZapretManager",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Error);
                });
            }
            finally
            {
                CleanupTempDirectory(tempDir, tempZipPath);
            }
        }

        private void EnsureNotCancelled()
        {
            if (_cancelRequested)
            {
                throw new OperationCanceledException();
            }
        }

        private static string GetInstallDirectory()
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (string.IsNullOrEmpty(localAppData))
            {
                throw new InvalidOperationException("Не удалось определить папку %LOCALAPPDATA%.");
            }
            return Path.Combine(localAppData, "ZapretManager");
        }

        private static bool IsTrustedHttpsUrl(string url)
        {
            if (string.IsNullOrEmpty(url)) return false;

            Uri uri;
            if (!Uri.TryCreate(url, UriKind.Absolute, out uri)) return false;
            if (!string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase)) return false;
            if (!string.IsNullOrEmpty(uri.UserInfo)) return false;
            return TrustedHosts.Contains(uri.Host);
        }

        private static HttpWebResponse OpenTrustedGetResponse(string url, string acceptHeader)
        {
            string currentUrl = url;
            for (int redirectCount = 0; redirectCount <= MaxRedirects; redirectCount++)
            {
                if (!IsTrustedHttpsUrl(currentUrl))
                {
                    throw new InvalidOperationException(
                        string.Format("Недоверенный URL загрузки: {0}", currentUrl));
                }

                HttpWebRequest request = (HttpWebRequest)WebRequest.Create(currentUrl);
                request.Method = "GET";
                request.UserAgent = UserAgent;
                request.AllowAutoRedirect = false;
                request.Timeout = 30000;
                request.ReadWriteTimeout = 30000;
                if (!string.IsNullOrEmpty(acceptHeader))
                {
                    request.Accept = acceptHeader;
                }

                HttpWebResponse response = (HttpWebResponse)request.GetResponse();
                int code = (int)response.StatusCode;
                if (code == 301 || code == 302 || code == 303 || code == 307 || code == 308)
                {
                    string location = response.Headers["Location"];
                    response.Close();
                    if (string.IsNullOrEmpty(location))
                    {
                        throw new WebException("Сервер вернул пустое перенаправление.");
                    }
                    Uri nextUri;
                    if (!Uri.TryCreate(new Uri(currentUrl), location, out nextUri))
                    {
                        throw new WebException("Некорректный адрес перенаправления.");
                    }
                    currentUrl = nextUri.AbsoluteUri;
                    continue;
                }

                if (code < 200 || code >= 300)
                {
                    string statusDesc = response.StatusDescription;
                    response.Close();
                    throw new WebException(string.Format("HTTP {0}: {1}", code, statusDesc));
                }

                return response;
            }

            throw new WebException("Превышено допустимое число перенаправлений.");
        }

        private static ReleaseInfo FetchLatestRelease()
        {
            string json;
            using (HttpWebResponse response = OpenTrustedGetResponse(LatestReleaseApiUrl, "application/vnd.github+json"))
            using (Stream stream = response.GetResponseStream())
            using (StreamReader reader = new StreamReader(stream, Encoding.UTF8))
            {
                json = reader.ReadToEnd();
            }

            JavaScriptSerializer serializer = new JavaScriptSerializer();
            serializer.MaxJsonLength = 8 * 1024 * 1024;
            Dictionary<string, object> root = serializer.Deserialize<Dictionary<string, object>>(json);
            if (root == null)
            {
                throw new InvalidDataException("Пустой ответ от GitHub Releases API.");
            }

            ReleaseInfo info = new ReleaseInfo();
            info.TagName = GetStringValue(root, "tag_name");

            object assetsObj;
            if (!root.TryGetValue("assets", out assetsObj) || assetsObj == null)
            {
                throw new InvalidDataException("В последнем релизе нет прикреплённых файлов.");
            }

            IEnumerable assetsEnum = assetsObj as IEnumerable;
            if (assetsEnum == null)
            {
                throw new InvalidDataException("Некорректный формат списка файлов релиза.");
            }

            ReleaseAsset fallbackZip = null;

            foreach (object item in assetsEnum)
            {
                Dictionary<string, object> assetDict = item as Dictionary<string, object>;
                if (assetDict == null) continue;

                string name = GetStringValue(assetDict, "name");
                string url = GetStringValue(assetDict, "browser_download_url");
                long size = GetLongValue(assetDict, "size");

                if (string.IsNullOrEmpty(name) || string.IsNullOrEmpty(url)) continue;

                if (string.Equals(name, "SHA256SUMS.txt", StringComparison.OrdinalIgnoreCase))
                {
                    info.ChecksumAsset = new ReleaseAsset { Name = name, DownloadUrl = url, Size = size };
                }
                else if (name.StartsWith("ZapretManager-v", StringComparison.OrdinalIgnoreCase) &&
                         name.EndsWith("-portable.zip", StringComparison.OrdinalIgnoreCase))
                {
                    info.ZipAsset = new ReleaseAsset { Name = name, DownloadUrl = url, Size = size };
                }
                else if (fallbackZip == null &&
                         name.EndsWith(".zip", StringComparison.OrdinalIgnoreCase) &&
                         name.IndexOf("ZapretManager", StringComparison.OrdinalIgnoreCase) >= 0)
                {
                    fallbackZip = new ReleaseAsset { Name = name, DownloadUrl = url, Size = size };
                }
            }

            if (info.ZipAsset == null)
            {
                info.ZipAsset = fallbackZip;
            }

            if (info.ZipAsset == null)
            {
                throw new InvalidDataException("В последнем релизе не найден архив ZapretManager-v*-portable.zip.");
            }
            if (info.ChecksumAsset == null)
            {
                throw new InvalidDataException("В последнем релизе не найден файл SHA256SUMS.txt. Установка прервана из соображений безопасности.");
            }
            if (!IsTrustedHttpsUrl(info.ZipAsset.DownloadUrl))
            {
                throw new InvalidOperationException("URL архива не принадлежит доверенному хосту GitHub.");
            }
            if (!IsTrustedHttpsUrl(info.ChecksumAsset.DownloadUrl))
            {
                throw new InvalidOperationException("URL SHA256SUMS.txt не принадлежит доверенному хосту GitHub.");
            }

            return info;
        }

        private static string GetStringValue(Dictionary<string, object> dict, string key)
        {
            object val;
            if (dict.TryGetValue(key, out val) && val != null)
            {
                return Convert.ToString(val);
            }
            return string.Empty;
        }

        private static long GetLongValue(Dictionary<string, object> dict, string key)
        {
            object val;
            if (dict.TryGetValue(key, out val) && val != null)
            {
                try
                {
                    return Convert.ToInt64(val);
                }
                catch
                {
                    return 0L;
                }
            }
            return 0L;
        }

        private static string DownloadText(string url, long maxBytes)
        {
            using (HttpWebResponse response = OpenTrustedGetResponse(url, "text/plain"))
            using (Stream stream = response.GetResponseStream())
            using (MemoryStream ms = new MemoryStream())
            {
                byte[] buffer = new byte[8192];
                long total = 0;
                int read;
                while ((read = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    total += read;
                    if (total > maxBytes)
                    {
                        throw new InvalidDataException("Файл SHA256SUMS.txt превышает допустимый размер.");
                    }
                    ms.Write(buffer, 0, read);
                }
                return Encoding.UTF8.GetString(ms.ToArray());
            }
        }

        private void DownloadFileWithProgress(string url, string destinationPath, long expectedSize)
        {
            using (HttpWebResponse response = OpenTrustedGetResponse(url, "application/octet-stream"))
            using (Stream stream = response.GetResponseStream())
            using (FileStream fs = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                long totalBytes = response.ContentLength > 0 ? response.ContentLength : expectedSize;
                byte[] buffer = new byte[65536];
                long bytesRead = 0;
                int lastPermille = -1;
                DateTime lastUpdate = DateTime.MinValue;

                int count;
                while ((count = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    EnsureNotCancelled();
                    fs.Write(buffer, 0, count);
                    bytesRead += count;

                    DateTime now = DateTime.UtcNow;
                    int permille = totalBytes > 0 ? (int)Math.Min(1000L, (bytesRead * 1000L) / totalBytes) : -1;
                    if (permille != lastPermille && ((now - lastUpdate).TotalMilliseconds >= 80 || bytesRead == totalBytes))
                    {
                        lastPermille = permille;
                        lastUpdate = now;
                        if (totalBytes > 0)
                        {
                            double mbDone = bytesRead / (1024.0 * 1024.0);
                            double mbTotal = totalBytes / (1024.0 * 1024.0);
                            int pct = (int)Math.Min(100L, (bytesRead * 100L) / totalBytes);
                            SetProgress(permille, false);
                            SetStatus(
                                string.Format("Скачивание... {0}%", pct),
                                string.Format("{0:F1} МБ из {1:F1} МБ", mbDone, mbTotal),
                                ColorText);
                        }
                        else
                        {
                            double mbDone = bytesRead / (1024.0 * 1024.0);
                            SetProgress(0, true);
                            SetStatus(
                                "Скачивание...",
                                string.Format("Загружено {0:F1} МБ", mbDone),
                                ColorText);
                        }
                    }
                }
            }
        }

        private static string ParseExpectedSha256(string checksumContent, string targetFileName)
        {
            if (string.IsNullOrEmpty(checksumContent) || string.IsNullOrEmpty(targetFileName))
            {
                return null;
            }

            string[] lines = checksumContent.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < lines.Length; i++)
            {
                string line = lines[i].Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;

                int sepIndex = line.IndexOfAny(new char[] { ' ', '\t' });
                if (sepIndex <= 0) continue;

                string hashPart = line.Substring(0, sepIndex).Trim();
                string filePart = line.Substring(sepIndex).Trim();
                if (filePart.StartsWith("*"))
                {
                    filePart = filePart.Substring(1).Trim();
                }

                string fileNameOnly = filePart;
                int slashIdx = fileNameOnly.LastIndexOfAny(new char[] { '/', '\\' });
                if (slashIdx >= 0 && slashIdx + 1 < fileNameOnly.Length)
                {
                    fileNameOnly = fileNameOnly.Substring(slashIdx + 1);
                }

                if (string.Equals(fileNameOnly, targetFileName, StringComparison.OrdinalIgnoreCase) &&
                    IsValidSha256Hex(hashPart))
                {
                    return hashPart.ToLowerInvariant();
                }
            }

            return null;
        }

        private static bool IsValidSha256Hex(string value)
        {
            if (value == null || value.Length != 64) return false;
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                bool isHex = (c >= '0' && c <= '9') ||
                             (c >= 'a' && c <= 'f') ||
                             (c >= 'A' && c <= 'F');
                if (!isHex) return false;
            }
            return true;
        }

        private static string ComputeFileSha256(string filePath)
        {
            using (SHA256 sha = SHA256.Create())
            using (FileStream fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                byte[] hashBytes = sha.ComputeHash(fs);
                StringBuilder sb = new StringBuilder(hashBytes.Length * 2);
                for (int i = 0; i < hashBytes.Length; i++)
                {
                    sb.Append(hashBytes[i].ToString("x2"));
                }
                return sb.ToString();
            }
        }

        private static bool ConstantTimeEqualsIgnoreCase(string a, string b)
        {
            if (a == null || b == null || a.Length != b.Length) return false;
            string la = a.ToLowerInvariant();
            string lb = b.ToLowerInvariant();
            int diff = 0;
            for (int i = 0; i < la.Length; i++)
            {
                diff |= la[i] ^ lb[i];
            }
            return diff == 0;
        }

        private void ExtractArchiveSafely(string zipPath, string installDir)
        {
            Directory.CreateDirectory(installDir);
            string installRoot = Path.GetFullPath(installDir);
            string installRootWithSep = installRoot.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                + Path.DirectorySeparatorChar;

            using (ZipArchive archive = ZipFile.OpenRead(zipPath))
            {
                bool stripTopPrefix = HasSingleTopLevelPrefix(archive, "ZapretManager/");
                int totalEntries = archive.Entries.Count;
                int processed = 0;
                int lastPermille = -1;

                foreach (ZipArchiveEntry entry in archive.Entries)
                {
                    processed++;
                    string rawName = entry.FullName.Replace('\\', '/');
                    if (stripTopPrefix && rawName.StartsWith("ZapretManager/", StringComparison.OrdinalIgnoreCase))
                    {
                        rawName = rawName.Substring("ZapretManager/".Length);
                    }

                    if (rawName.Length == 0 || rawName == "/")
                    {
                        continue;
                    }

                    // Reject absolute paths and drive prefixes before combining.
                    if (rawName.StartsWith("/") || rawName.IndexOf(':') >= 0)
                    {
                        throw new InvalidDataException(
                            string.Format("Небезопасный путь в архиве: {0}", entry.FullName));
                    }

                    bool isDirectory = rawName.EndsWith("/");
                    string relPath = rawName.Replace('/', Path.DirectorySeparatorChar);
                    if (Path.IsPathRooted(relPath))
                    {
                        throw new InvalidDataException(
                            string.Format("Небезопасный путь в архиве: {0}", entry.FullName));
                    }

                    string destPath = Path.GetFullPath(Path.Combine(installRoot, relPath));
                    if (!destPath.StartsWith(installRootWithSep, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidDataException(
                            string.Format("Обнаружена попытка zip-slip в архиве: {0}", entry.FullName));
                    }

                    if (isDirectory || string.IsNullOrEmpty(entry.Name))
                    {
                        Directory.CreateDirectory(destPath);
                    }
                    else
                    {
                        if (File.Exists(destPath) && ShouldPreserveUserFile(relPath))
                        {
                            continue;
                        }

                        string parentDir = Path.GetDirectoryName(destPath);
                        if (!string.IsNullOrEmpty(parentDir))
                        {
                            Directory.CreateDirectory(parentDir);
                        }

                        try
                        {
                            using (Stream inStream = entry.Open())
                            using (FileStream outStream = new FileStream(destPath, FileMode.Create, FileAccess.Write, FileShare.None))
                            {
                                inStream.CopyTo(outStream);
                            }
                        }
                        catch (IOException ioEx)
                        {
                            throw new IOException(
                                string.Format("Не удалось перезаписать '{0}'. Закройте ZapretManager и повторите попытку.\n{1}", relPath, ioEx.Message),
                                ioEx);
                        }
                        catch (UnauthorizedAccessException uaEx)
                        {
                            throw new IOException(
                                string.Format("Нет доступа для записи '{0}'. Закройте ZapretManager и повторите попытку.", relPath),
                                uaEx);
                        }
                    }

                    if (totalEntries > 0)
                    {
                        int permille = (int)Math.Min(1000L, (processed * 1000L) / totalEntries);
                        if (permille - lastPermille >= 10 || processed == totalEntries)
                        {
                            lastPermille = permille;
                            int pct = (int)Math.Min(100L, (processed * 100L) / totalEntries);
                            SetProgress(permille, false);
                            SetStatus(
                                string.Format("Распаковка... {0}%", pct),
                                entry.Name,
                                ColorText);
                        }
                    }
                }
            }
        }

        private static bool HasSingleTopLevelPrefix(ZipArchive archive, string prefix)
        {
            bool sawEntry = false;
            foreach (ZipArchiveEntry entry in archive.Entries)
            {
                string norm = entry.FullName.Replace('\\', '/');
                if (norm.Length == 0) continue;
                sawEntry = true;
                if (!norm.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }
            return sawEntry;
        }

        private static bool ShouldPreserveUserFile(string relativePath)
        {
            string norm = relativePath.Replace('/', '\\').TrimStart('\\');
            if (string.Equals(norm, "app_config.json", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (norm.StartsWith("zapret\\lists\\", StringComparison.OrdinalIgnoreCase) &&
                norm.EndsWith("-user.txt", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            return false;
        }

        private static void CreateShortcuts(string exePath, string workDir, bool includeDesktop)
        {
            string startMenuDir = Environment.GetFolderPath(Environment.SpecialFolder.Programs);
            if (!string.IsNullOrEmpty(startMenuDir))
            {
                Directory.CreateDirectory(startMenuDir);
                CreateWindowsShortcut(
                    Path.Combine(startMenuDir, "ZapretManager.lnk"),
                    exePath,
                    workDir,
                    "ZapretManager");
            }

            if (includeDesktop)
            {
                string desktopDir = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
                if (!string.IsNullOrEmpty(desktopDir))
                {
                    CreateWindowsShortcut(
                        Path.Combine(desktopDir, "ZapretManager.lnk"),
                        exePath,
                        workDir,
                        "ZapretManager");
                }
            }
        }

        private static void CreateWindowsShortcut(string shortcutPath, string targetPath, string workingDir, string description)
        {
            object shell = null;
            object shortcut = null;
            try
            {
                Type shellType = Type.GetTypeFromProgID("WScript.Shell");
                if (shellType == null)
                {
                    return;
                }

                shell = Activator.CreateInstance(shellType);
                shortcut = shellType.InvokeMember(
                    "CreateShortcut",
                    BindingFlags.InvokeMethod,
                    null,
                    shell,
                    new object[] { shortcutPath });

                if (shortcut == null)
                {
                    return;
                }

                Type shortcutType = shortcut.GetType();
                shortcutType.InvokeMember("TargetPath", BindingFlags.SetProperty, null, shortcut, new object[] { targetPath });
                shortcutType.InvokeMember("WorkingDirectory", BindingFlags.SetProperty, null, shortcut, new object[] { workingDir });
                shortcutType.InvokeMember("Description", BindingFlags.SetProperty, null, shortcut, new object[] { description });
                shortcutType.InvokeMember("IconLocation", BindingFlags.SetProperty, null, shortcut, new object[] { targetPath + ",0" });
                shortcutType.InvokeMember("Save", BindingFlags.InvokeMethod, null, shortcut, null);
            }
            catch
            {
                // Shortcut creation failure should not abort an otherwise valid install.
            }
            finally
            {
                if (shortcut != null && Marshal.IsComObject(shortcut))
                {
                    Marshal.FinalReleaseComObject(shortcut);
                }
                if (shell != null && Marshal.IsComObject(shell))
                {
                    Marshal.FinalReleaseComObject(shell);
                }
            }
        }

        private void LaunchAppIfRequested()
        {
            if (_chkLaunchAfter.Checked && !string.IsNullOrEmpty(_installedExePath) && File.Exists(_installedExePath))
            {
                LaunchExecutable(_installedExePath, Path.GetDirectoryName(_installedExePath));
            }
        }

        private static void LaunchExecutable(string exePath, string workDir)
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = exePath;
                psi.WorkingDirectory = workDir;
                psi.UseShellExecute = true;
                Process.Start(psi);
            }
            catch (Win32Exception)
            {
                // User may cancel the UAC prompt for ZapretManager.exe.
            }
            catch
            {
            }
        }

        private static void CleanupTempDirectory(string tempDir, string tempZipPath)
        {
            try
            {
                if (!string.IsNullOrEmpty(tempZipPath) && File.Exists(tempZipPath))
                {
                    File.Delete(tempZipPath);
                }
            }
            catch
            {
            }

            try
            {
                if (!string.IsNullOrEmpty(tempDir) && Directory.Exists(tempDir))
                {
                    Directory.Delete(tempDir, true);
                }
            }
            catch
            {
            }
        }
    }
}
