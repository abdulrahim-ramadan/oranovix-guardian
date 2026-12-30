# Changelog

All notable changes to Oranovix Guardian are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
How versions are bumped and released is described in [CONTRIBUTING.md](CONTRIBUTING.md).

## [Unreleased]

### Changed
- Fewer false alarms for `innerHTML`, `outerHTML`, `insertAdjacentHTML()` and `document.write()` in JavaScript and TypeScript: fixed HTML strings are now a LOW "Info: static HTML" hint instead of HIGH, HTML built from variables is MEDIUM, and only data from the URL, cookies, web storage, `postMessage`, `fetch` responses, input values or form data is HIGH, with the line the data comes from. Values passed through `DOMPurify.sanitize()` and `innerHTML = ''` are no longer reported. Info hints barely change the risk score.

### Fixed
- HTML built with template literals (`` `<b>${name}</b>` ``) is now checked; it was skipped before.

## [1.2.0] - 2026-11-28

### Added
- Live Defense: watches a project folder and reports new, changed and deleted files against a signed baseline; changes can be accepted one by one or all at once.
- Threat Feed: daily security news and actively exploited vulnerabilities (CISA KEV and RSS feeds), matched on this computer against your own projects. Off by default.
- My Projects: register your projects and their sites; the app checks the sites' uptime and tells you when a feed item affects a project.
- Log Sentinel: reads your web server's access logs (nginx, Apache, JSON lines) and reports SQL injection, XSS, path traversal, brute force, scans and web shells. Detection only; nothing from the logs leaves the computer. Events can be exported as CSV.
- Daily report by email and Telegram, with optional instant alerts for CRITICAL findings. Off by default, asks for consent per channel, sends only counts, rule names and relative paths.
- Dependency scan: known vulnerabilities (CVE, GHSA) in Python and npm dependencies from a local copy of the OSV database, with the version to upgrade to.
- Django and Django REST Framework rules: CSRF, SSRF, open redirects, path traversal, XSS, raw SQL and insecure settings, with taint tracking to keep false alarms low.
- More secrets: private keys of every kind, Google service accounts, Stripe, Slack, Google API, SendGrid and Telegram keys, connection strings and secrets in settings files.
- One alarm for every CRITICAL finding (sound, notification, taskbar flash), never twice for the same finding.

### Changed
- Your data (settings, databases, custom rules, reports) now lives in one data folder, `%LOCALAPPDATA%\Oranovix Guardian`, and is kept on update and uninstall; data of older versions is moved there once.
- Every language in a folder is scanned in one run, third-party folders (venv, node_modules and so on) are skipped, and duplicate findings of different engines are merged into one.
- Fewer false positives in the Python, JavaScript and PHP rules, and a risk score that no longer jumps to 100 at the first finding.
- The PDF report masks secret values unless you switch that on in Settings, and a `<` or `&` in a finding no longer stops the report.
- The Gemini API key is kept in the Windows Credential Manager, and nothing goes to the online AI without your consent; secrets in code are replaced before anything is sent.
- The main window uses the native Windows frame and the app has its own icon in the taskbar and shortcuts.
- The code moved into one `src/oranovix_guardian` package, and the app starts faster.
- The startup console shows the real state: version, active rules, vulnerability database, AI and monitors.
- The installer ships a one-folder build and asks you to close the running app before an update, so an update no longer fails with "DeleteFile failed".
- The version is shown the same everywhere, and the exe shows it in Properties, Details.

### Fixed
- Scanner robustness: one file that cannot be analysed (very deep expressions, files above 5 MB) no longer stops the scan of the files after it, and links out of the scanned folder are not followed.
- Custom rules with patterns that could hang a scan (ReDoS) are refused when they are added, imported or loaded.
- Long values no longer break a Telegram message, and a bot token is removed from error texts in every form.

### Removed
- The "Professional Edition" label: there is only one edition.

## [1.1.0] - 2026-03-31

### Added
- Secrets detection in every text file: AWS, OpenAI and GitHub keys, passwords, connection strings, private keys and JWTs, with masked values on screen.
- Python AST analysis: dangerous functions, SQL built from strings, hardcoded secrets, insecure imports and weak hashes.
- AI fix suggestions for every finding, from Gemini or from an offline set of fixes.
- Rule engine with ten built-in rules and your own regex rules: add, test, switch on or off, import and export them in Settings.

## [1.0.0] - 2026-03-31

### Added
- First release: security scanner for Python (Bandit and own rules), JavaScript and TypeScript, PHP, Java and C#.
- Explanations of each vulnerability with CWE and OWASP references.
- Dark and light theme; English, German and Arabic.
- PDF reports, scan history and sound alerts.
- Optional AI analysis with the Gemini API.

[Unreleased]: https://github.com/abdulrahim-ramadan/oranovix-guardian/compare/v1.2.0...HEAD
[1.2.0]: https://github.com/abdulrahim-ramadan/oranovix-guardian/releases/tag/v1.2.0
[1.1.0]: https://github.com/abdulrahim-ramadan/oranovix-guardian/releases/tag/v.1.1.0
