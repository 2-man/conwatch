//! Windows toast notifications without extra dependencies: a hidden PowerShell call into the WinRT
//! toast API. Title and text travel through environment variables, never through the script text.

#[cfg(windows)]
const SCRIPT: &str = r#"
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null
$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$n = $x.GetElementsByTagName('text')
$n.Item(0).AppendChild($x.CreateTextNode($env:CW_TITLE)) | Out-Null
$n.Item(1).AppendChild($x.CreateTextNode($env:CW_BODY)) | Out-Null
$t = [Windows.UI.Notifications.ToastNotification]::new($x)
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe').Show($t)
"#;

/// Show a toast and report whether it was handed to Windows.
#[cfg(windows)]
pub fn toast_blocking(title: &str, body: &str) -> Result<(), String> {
    let clip = |s: &str, n: usize| s.chars().take(n).collect::<String>();
    let out = crate::no_window(
        std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", SCRIPT])
            .env("CW_TITLE", clip(title, 80))
            .env("CW_BODY", clip(body, 200)),
    )
    .output()
    .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

#[cfg(not(windows))]
pub fn toast_blocking(_title: &str, _body: &str) -> Result<(), String> {
    Err("notifications are not implemented on this platform yet".into())
}

/// Fire and forget (PowerShell start-up takes a moment, so never on the sampling thread).
pub fn toast(title: &str, body: &str) {
    let (t, b) = (title.to_string(), body.to_string());
    std::thread::spawn(move || {
        let _ = toast_blocking(&t, &b);
    });
}
