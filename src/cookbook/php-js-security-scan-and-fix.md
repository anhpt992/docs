# PHP + JavaScript/jQuery Security: Scan & Fix Checklist

This guide provides a systematic approach to auditing and hardening a PHP web application that uses JavaScript, jQuery, and third-party libraries. Each section covers **what to scan for**, **why it matters**, and **how to fix it**.

---

## Table of Contents

1. [PHP Server-Side Security](#1-php-server-side-security)
2. [SQL Injection](#2-sql-injection)
3. [Cross-Site Scripting (XSS)](#3-cross-site-scripting-xss)
4. [Cross-Site Request Forgery (CSRF)](#4-cross-site-request-forgery-csrf)
5. [File Upload Vulnerabilities](#5-file-upload-vulnerabilities)
6. [Authentication & Session Management](#6-authentication--session-management)
7. [Sensitive Data Exposure](#7-sensitive-data-exposure)
8. [HTTP Security Headers](#8-http-security-headers)
9. [JavaScript & jQuery Client-Side Security](#9-javascript--jquery-client-side-security)
10. [Third-Party Library & Dependency Auditing](#10-third-party-library--dependency-auditing)
11. [Content Security Policy (CSP)](#11-content-security-policy-csp)
12. [Server & PHP Configuration Hardening](#12-server--php-configuration-hardening)
13. [API Security](#13-api-security)
14. [Automated Scanning Tools](#14-automated-scanning-tools)
15. [Quick-Reference Checklist](#15-quick-reference-checklist)

---

## 1. PHP Server-Side Security

### 1.1 Input Validation & Sanitization

**Scan for:**
```bash
# Find direct usage of $_GET, $_POST, $_REQUEST without filtering
grep -rn '\$_GET\|\$_POST\|\$_REQUEST\|\$_COOKIE' --include="*.php" .
```

**Bad pattern:**
```php
// Never trust raw superglobal input
$name = $_GET['name'];
echo "Hello " . $name;
```

**Fix:**
```php
// Always validate and sanitize before use
$name = filter_input(INPUT_GET, 'name', FILTER_SANITIZE_SPECIAL_CHARS);
$age  = filter_input(INPUT_GET, 'age',  FILTER_VALIDATE_INT);

if ($age === false || $age === null) {
    throw new \InvalidArgumentException('Invalid age parameter.');
}
```

Use `filter_input()` with appropriate `FILTER_*` constants for every external input. For complex validation, use a validation library (e.g., Respect/Validation or Yii's built-in validators).

### 1.2 Error Reporting

**Scan for:**
```bash
grep -rn 'display_errors\s*=\s*On\|error_reporting(E_ALL)' --include="*.php" .
grep -rn 'ini_set.*display_errors.*1' --include="*.php" .
```

**Fix — `php.ini` (production):**
```ini
display_errors = Off
display_startup_errors = Off
log_errors = On
error_log = /var/log/php/error.log
error_reporting = E_ALL
```

**Fix — application bootstrap:**
```php
if ($_SERVER['APP_ENV'] !== 'production') {
    ini_set('display_errors', '1');
    error_reporting(E_ALL);
} else {
    ini_set('display_errors', '0');
    error_reporting(E_ALL); // still log, just don't display
}
```

### 1.3 `eval()` and Code Execution

**Scan for:**
```bash
grep -rn '\beval\b\|preg_replace.*\/e\|assert\s*(' --include="*.php" .
grep -rn 'system\s*(\|exec\s*(\|shell_exec\s*(\|passthru\s*(' --include="*.php" .
```

**Fix:** Remove all `eval()` calls. If dynamic code execution is genuinely required, use a whitelist approach and never allow user-controlled values inside.

---

## 2. SQL Injection

### 2.1 Find Vulnerable Queries

**Scan for:**
```bash
# Concatenated queries — highest risk
grep -rn 'mysql_query\|mysqli_query\|pg_query' --include="*.php" . | grep '\$'
grep -rn '"SELECT\|"INSERT\|"UPDATE\|"DELETE' --include="*.php" . | grep '\.'
grep -rn "\"SELECT\|\"INSERT\|\"UPDATE\|\"DELETE" --include="*.php" . | grep '\$'
```

**Bad pattern:**
```php
$id    = $_GET['id'];
$query = "SELECT * FROM users WHERE id = $id";
$result = mysqli_query($conn, $query);
```

**Fix — Prepared statements (MySQLi):**
```php
$stmt = $conn->prepare('SELECT * FROM users WHERE id = ?');
$stmt->bind_param('i', $id);
$id = (int) filter_input(INPUT_GET, 'id', FILTER_VALIDATE_INT);
$stmt->execute();
$result = $stmt->get_result();
```

**Fix — PDO (recommended):**
```php
$pdo  = new PDO($dsn, $user, $pass, [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id AND status = :status');
$stmt->execute([':id' => (int)$id, ':status' => 'active']);
$rows = $stmt->fetchAll(PDO::FETCH_ASSOC);
```

### 2.2 ORM Layer (Yii / Eloquent / Doctrine)

Even with an ORM, raw query fragments are dangerous:

```php
// BAD — user input injected into raw fragment
User::find()->where("username = '$username'")->all();

// GOOD — parameterized
User::find()->where(['username' => $username])->all();

// GOOD — raw fragment with bound value
User::find()->where('username = :u', [':u' => $username])->all();
```

---

## 3. Cross-Site Scripting (XSS)

### 3.1 Reflected & Stored XSS — PHP Side

**Scan for:**
```bash
grep -rn 'echo\s\+\$_\|print\s\+\$_\|echo.*\$_GET\|echo.*\$_POST' --include="*.php" .
grep -rn 'echo.*\$row\|echo.*\$result\|echo.*\$data' --include="*.php" .
```

**Bad:**
```php
echo $_GET['search'];
echo "<p>" . $row['comment'] . "</p>";
```

**Fix — always escape output:**
```php
// HTML context
echo htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');

// Helper function
function e(string $value): string {
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

echo '<p>' . e($row['comment']) . '</p>';
```

**For HTML attribute context:**
```php
<input value="<?= e($userValue) ?>">
```

**For URLs:**
```php
$url = filter_var($input, FILTER_VALIDATE_URL) ? $input : '#';
echo '<a href="' . e($url) . '">link</a>';
```

### 3.2 DOM-Based XSS — JavaScript Side

**Scan for:**
```bash
grep -rn 'innerHTML\|outerHTML\|document\.write\|\.html(' --include="*.js" .
grep -rn 'location\.hash\|location\.search\|location\.href' --include="*.js" .
```

**Bad:**
```javascript
// Attacker controls location.hash → XSS
document.getElementById('output').innerHTML = location.hash.slice(1);

// jQuery .html() with untrusted data
$('#result').html(userData);
```

**Fix:**
```javascript
// Use .text() instead of .html() for plain text
$('#result').text(userData);

// When HTML is needed, use DOMPurify to sanitize first
import DOMPurify from 'dompurify';
$('#result').html(DOMPurify.sanitize(userData));

// For URL params, always encode
const params = new URLSearchParams(location.search);
document.getElementById('name').textContent = params.get('name') ?? '';
```

---

## 4. Cross-Site Request Forgery (CSRF)

### 4.1 PHP CSRF Tokens

**Scan for missing CSRF protection:**
```bash
grep -rn '<form' --include="*.php" . | grep -v 'csrf\|token\|_token'
```

**Implement token generation and validation:**
```php
// Generate on session start
if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
}

// Embed in every form
echo '<input type="hidden" name="csrf_token" value="' . $_SESSION['csrf_token'] . '">';

// Validate on POST
function validateCsrf(): void {
    $token = $_POST['csrf_token'] ?? '';
    if (!hash_equals($_SESSION['csrf_token'], $token)) {
        http_response_code(403);
        exit('Invalid CSRF token.');
    }
}
```

### 4.2 jQuery AJAX Requests

```javascript
// Read the CSRF token from a meta tag (safer than a cookie for AJAX)
const csrfToken = document.querySelector('meta[name="csrf-token"]').content;

// Set globally for all jQuery AJAX calls
$.ajaxSetup({
    beforeSend: function (xhr) {
        xhr.setRequestHeader('X-CSRF-Token', csrfToken);
    }
});

// Or per-request
$.ajax({
    url: '/api/update',
    type: 'POST',
    headers: { 'X-CSRF-Token': csrfToken },
    data: { id: 1 }
});
```

**PHP validation for AJAX:**
```php
$token = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? '';
if (!hash_equals($_SESSION['csrf_token'], $token)) {
    http_response_code(403);
    echo json_encode(['error' => 'CSRF validation failed']);
    exit;
}
```

---

## 5. File Upload Vulnerabilities

### 5.1 Scan for Unsafe Upload Handling

```bash
grep -rn 'move_uploaded_file\|$_FILES' --include="*.php" .
```

### 5.2 Comprehensive Fix

```php
function safeFileUpload(array $file, string $targetDir): string
{
    // 1. Validate upload integrity
    if (!is_uploaded_file($file['tmp_name'])) {
        throw new \RuntimeException('Invalid file upload.');
    }

    // 2. Whitelist allowed MIME types (verify via content, not extension)
    $allowedMimes = ['image/jpeg', 'image/png', 'image/gif', 'application/pdf'];
    $finfo = new \finfo(FILEINFO_MIME_TYPE);
    $detectedMime = $finfo->file($file['tmp_name']);

    if (!in_array($detectedMime, $allowedMimes, true)) {
        throw new \RuntimeException('File type not permitted.');
    }

    // 3. Limit file size (also enforce in php.ini: upload_max_filesize)
    if ($file['size'] > 5 * 1024 * 1024) {
        throw new \RuntimeException('File exceeds size limit.');
    }

    // 4. Generate a random filename — never use user-supplied name
    $ext      = match ($detectedMime) {
        'image/jpeg'      => 'jpg',
        'image/png'       => 'png',
        'image/gif'       => 'gif',
        'application/pdf' => 'pdf',
    };
    $filename = bin2hex(random_bytes(16)) . '.' . $ext;
    $dest     = rtrim($targetDir, '/') . '/' . $filename;

    // 5. Store OUTSIDE the web root, or in a directory with no PHP execution
    move_uploaded_file($file['tmp_name'], $dest);

    return $filename;
}
```

**nginx config to block PHP execution in upload directories:**
```nginx
location /uploads/ {
    location ~* \.php$ { deny all; }
}
```

---

## 6. Authentication & Session Management

### 6.1 Password Hashing

**Scan for weak hashing:**
```bash
grep -rn 'md5\s*(\|sha1\s*(' --include="*.php" . | grep -i 'pass\|pwd\|secret'
```

**Fix:**
```php
// Store
$hash = password_hash($plainPassword, PASSWORD_ARGON2ID, [
    'memory_cost' => 65536,
    'time_cost'   => 4,
    'threads'     => 2,
]);

// Verify
if (password_verify($plainPassword, $storedHash)) {
    // Also rehash if algorithm/cost changed
    if (password_needs_rehash($storedHash, PASSWORD_ARGON2ID)) {
        $newHash = password_hash($plainPassword, PASSWORD_ARGON2ID);
        // update stored hash
    }
}
```

### 6.2 Session Hardening

```php
// Must be called BEFORE session_start()
ini_set('session.cookie_httponly', '1');
ini_set('session.cookie_secure', '1');    // HTTPS only
ini_set('session.cookie_samesite', 'Strict');
ini_set('session.use_strict_mode', '1');
ini_set('session.use_only_cookies', '1');

session_start();

// Regenerate ID on privilege change (login, role change)
session_regenerate_id(true);
```

**Scan for missing session_regenerate_id:**
```bash
grep -rn 'session_start' --include="*.php" . 
# Check files without session_regenerate_id after login logic
grep -rn 'login\|authenticate' --include="*.php" . | grep -v 'regenerate'
```

### 6.3 Brute-Force Protection

```php
// Simple rate-limiting with APCu or Redis
function checkLoginAttempts(string $ip): void {
    $key      = 'login_fail:' . $ip;
    $attempts = apcu_fetch($key) ?: 0;

    if ($attempts >= 5) {
        http_response_code(429);
        exit('Too many attempts. Try again later.');
    }
}

function recordFailedAttempt(string $ip): void {
    $key = 'login_fail:' . $ip;
    apcu_inc($key, 1, $success, 900); // 15-minute window
}
```

---

## 7. Sensitive Data Exposure

### 7.1 Hardcoded Credentials & Keys

**Scan for:**
```bash
grep -rn 'password\s*=\s*["'"'"']\|api_key\s*=\s*["'"'"']\|secret\s*=\s*["'"'"']' --include="*.php" .
grep -rn 'DB_PASS\|DB_PASSWORD\|SECRET_KEY\|API_KEY' --include="*.php" --include="*.js" .
grep -rn 'sk_live_\|pk_live_\|AKIA\|ghp_' --include="*.php" --include="*.js" --include="*.env" .
```

**Fix:** Move all secrets to environment variables or a secrets manager. Never commit `.env` files.

```php
// Load with vlucas/phpdotenv in dev, inject via environment in production
$dbPass = getenv('DB_PASSWORD') ?: throw new \RuntimeException('DB_PASSWORD not set');
```

**`.gitignore` essentials:**
```
.env
.env.local
config/secrets.php
*.key
*.pem
```

### 7.2 Sensitive Data in JavaScript

```bash
grep -rn 'api_key\|apiKey\|secret\|password\|token' --include="*.js" src/
```

Never embed API keys, tokens, or passwords in front-end JS. Proxy all authenticated API calls through your PHP backend.

---

## 8. HTTP Security Headers

### 8.1 Scan Current Headers

```bash
curl -I https://yourdomain.com 2>/dev/null | grep -i 'x-frame\|x-content\|strict-transport\|content-security\|permissions'
```

### 8.2 PHP Implementation

```php
// Place in a global middleware or front-controller (index.php)
header('X-Frame-Options: SAMEORIGIN');
header('X-Content-Type-Options: nosniff');
header('X-XSS-Protection: 1; mode=block');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
header('Strict-Transport-Security: max-age=31536000; includeSubDomains; preload');
header("Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-GENERATED_NONCE' https://ajax.googleapis.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; frame-ancestors 'none'");
```

### 8.3 nginx / Apache Configuration

**nginx:**
```nginx
add_header X-Frame-Options "SAMEORIGIN" always;
add_header X-Content-Type-Options "nosniff" always;
add_header Referrer-Policy "strict-origin-when-cross-origin" always;
add_header Permissions-Policy "camera=(), microphone=()" always;
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
```

**Apache `.htaccess`:**
```apache
Header always set X-Frame-Options "SAMEORIGIN"
Header always set X-Content-Type-Options "nosniff"
Header always set Referrer-Policy "strict-origin-when-cross-origin"
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
```

---

## 9. JavaScript & jQuery Client-Side Security

### 9.1 jQuery Deprecated / Dangerous Methods

**Scan for:**
```bash
grep -rn '\.html(\|\.append(\|\.prepend(\|\.after(\|\.before(' --include="*.js" .
grep -rn 'document\.write\|eval(' --include="*.js" .
```

**Fix patterns:**

| Dangerous | Safe Alternative |
|-----------|-----------------|
| `$el.html(data)` | `$el.text(data)` or `$el.html(DOMPurify.sanitize(data))` |
| `$.parseJSON(str)` | `JSON.parse(str)` (built-in, safer) |
| `document.write(x)` | DOM manipulation methods |
| `eval(code)` | Remove entirely |
| `$('#el').attr('href', url)` | Validate URL before setting |

### 9.2 Open Redirect via JavaScript

```javascript
// BAD
const redirect = new URLSearchParams(location.search).get('next');
location.href = redirect; // attacker sets next=https://evil.com

// GOOD — only allow relative paths or known domains
function safeRedirect(url) {
    const allowed = /^\/[^/\\]/; // relative path only
    if (allowed.test(url)) {
        location.href = url;
    } else {
        location.href = '/';
    }
}
```

### 9.3 `postMessage` Security

```javascript
// BAD — accepts messages from any origin
window.addEventListener('message', (event) => {
    document.getElementById('output').innerHTML = event.data;
});

// GOOD
const TRUSTED_ORIGIN = 'https://yourdomain.com';
window.addEventListener('message', (event) => {
    if (event.origin !== TRUSTED_ORIGIN) return;
    document.getElementById('output').textContent = String(event.data);
});
```

### 9.4 Prototype Pollution

Watch for libraries and code that merge objects unsafely:

```javascript
// BAD
function merge(target, source) {
    for (const key of Object.keys(source)) {
        target[key] = source[key]; // '__proto__' key poisons the prototype
    }
}

// GOOD — use Object.assign with a null prototype or lodash's _.merge which handles this
const safe = Object.assign(Object.create(null), userInput);
```

---

## 10. Third-Party Library & Dependency Auditing

### 10.1 PHP Dependencies (Composer)

```bash
# Install security checker
composer require --dev roave/security-advisories:dev-latest

# Or use the Symfony CLI tool
composer audit

# Manual scan with Composer
composer audit --format=table
```

**Keep dependencies current:**
```bash
composer outdated --direct
composer update --with-all-dependencies
```

### 10.2 JavaScript Dependencies (npm/yarn)

```bash
# Audit all packages
npm audit
npm audit --audit-level=high

# Auto-fix where safe
npm audit fix

# Check for outdated packages
npm outdated
```

**Scan for known-vulnerable jQuery versions:**
```bash
grep -rn 'jquery' package.json package-lock.json --include="*.json" .
# jQuery < 3.5.0 has XSS vulnerabilities — always use 3.7.x or later
```

### 10.3 CDN Subresource Integrity (SRI)

Always add `integrity` and `crossorigin` to CDN-loaded scripts and stylesheets:

```html
<!-- BAD -->
<script src="https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js"></script>

<!-- GOOD -->
<script
  src="https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js"
  integrity="sha384-1H217gwSVyLSIfaLxHbE7dRb3v4mYCKbpQvzx0cegeju1MVsGrX5xXxAvs/HgeFs"
  crossorigin="anonymous">
</script>
```

Generate SRI hashes: `openssl dgst -sha384 -binary jquery.min.js | openssl base64 -A`

---

## 11. Content Security Policy (CSP)

### 11.1 Build a Strict CSP

A CSP with `unsafe-inline` script-src negates most XSS protection. Use nonces instead:

```php
// Generate a cryptographic nonce per request
$nonce = base64_encode(random_bytes(16));
$_REQUEST['csp_nonce'] = $nonce; // pass to view layer

header("Content-Security-Policy: " . implode('; ', [
    "default-src 'self'",
    "script-src 'self' 'nonce-{$nonce}' https://ajax.googleapis.com",
    "style-src 'self' 'nonce-{$nonce}'",
    "img-src 'self' data: https:",
    "font-src 'self' https://fonts.gstatic.com",
    "connect-src 'self'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "upgrade-insecure-requests",
]));
```

**Add nonce to inline scripts/styles:**
```html
<script nonce="<?= htmlspecialchars($nonce, ENT_QUOTES) ?>">
    // inline JS is now allowed
    $(document).ready(function () { /* ... */ });
</script>
```

### 11.2 Test Your CSP

Use [https://csp-evaluator.withgoogle.com/](https://csp-evaluator.withgoogle.com/) to evaluate your policy.

---

## 12. Server & PHP Configuration Hardening

### 12.1 `php.ini` Production Settings

```ini
; Disable dangerous functions
disable_functions = exec,passthru,shell_exec,system,proc_open,popen,curl_exec,curl_multi_exec,parse_ini_file,show_source,phpinfo

; Hide PHP version
expose_php = Off

; Limit file access
open_basedir = /var/www/html:/tmp

; Session security
session.use_strict_mode = 1
session.cookie_httponly = 1
session.cookie_secure = 1
session.cookie_samesite = Strict
session.use_only_cookies = 1
session.gc_maxlifetime = 1800

; File uploads
file_uploads = On
upload_max_filesize = 5M
max_file_uploads = 5
```

### 12.2 Web Server Hardening

**nginx — hide server version, block sensitive files:**
```nginx
server_tokens off;

# Block access to dot-files (.env, .git, etc.)
location ~ /\. {
    deny all;
    return 404;
}

# Block access to composer files
location ~* (composer\.json|composer\.lock|\.env|\.gitignore|Makefile)$ {
    deny all;
    return 404;
}
```

**Apache `.htaccess`:**
```apache
ServerTokens Prod
ServerSignature Off

# Deny access to sensitive files
<FilesMatch "(\.env|composer\.(json|lock)|\.git|Makefile)$">
    Require all denied
</FilesMatch>
```

---

## 13. API Security

### 13.1 REST API Endpoint Hardening

```php
// Enforce JSON content-type on API routes
if ($_SERVER['CONTENT_TYPE'] !== 'application/json') {
    http_response_code(415);
    exit(json_encode(['error' => 'Unsupported Media Type']));
}

// Rate limiting header example
header('X-RateLimit-Limit: 60');
header('X-RateLimit-Remaining: ' . $remaining);
header('X-RateLimit-Reset: ' . (time() + 60));

// Always return JSON errors (never HTML stack traces)
set_exception_handler(function (\Throwable $e) {
    http_response_code(500);
    echo json_encode(['error' => 'Internal server error']);
    // log $e internally
});
```

### 13.2 JWT Validation (if used)

```php
// Always validate algorithm explicitly — never trust the header's "alg"
use Firebase\JWT\JWT;
use Firebase\JWT\Key;

$decoded = JWT::decode($token, new Key($secret, 'HS256')); // pin to HS256
```

### 13.3 CORS Policy

```php
$allowedOrigins = ['https://yourdomain.com', 'https://app.yourdomain.com'];
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';

if (in_array($origin, $allowedOrigins, true)) {
    header("Access-Control-Allow-Origin: $origin");
    header('Vary: Origin');
}
header('Access-Control-Allow-Methods: GET, POST, PUT, DELETE, OPTIONS');
header('Access-Control-Allow-Headers: Content-Type, X-CSRF-Token, Authorization');
header('Access-Control-Max-Age: 86400');
```

---

## 14. Automated Scanning Tools

### 14.1 Static Analysis (run locally / in CI)

| Tool | Scope | Command |
|------|-------|---------|
| **Psalm** | PHP static analysis | `vendor/bin/psalm --taint-analysis` |
| **PHPStan** | PHP type/flow analysis | `vendor/bin/phpstan analyse src --level=8` |
| **PHPCS Security Audit** | PHP code patterns | `phpcs --standard=Security src/` |
| **ESLint** + `eslint-plugin-security` | JavaScript | `npx eslint --plugin security src/` |
| **Semgrep** | Multi-language SAST | `semgrep --config=auto .` |
| **npm audit** | JS dependencies | `npm audit --audit-level=high` |
| **Composer audit** | PHP dependencies | `composer audit` |

### 14.2 Dynamic / DAST Scanning

| Tool | Type | Notes |
|------|------|-------|
| **OWASP ZAP** | DAST | Free, runs against live app |
| **Nikto** | Web server scanner | `nikto -h https://yourdomain.com` |
| **SQLMap** | SQL injection | `sqlmap -u "https://yourdomain.com/page?id=1"` |
| **Burp Suite Community** | Proxy/interceptor | Manual + automated scanning |

### 14.3 Secrets Scanning

```bash
# Install truffleHog
pip install trufflehog

# Scan git history for leaked secrets
trufflehog git file://. --since-commit HEAD~50 --only-verified

# Or use gitleaks
gitleaks detect --source . --log-level warn
```

### 14.4 SSL/TLS Audit

```bash
# Test TLS configuration
docker run --rm drwetter/testssl.sh https://yourdomain.com

# Or use the online tool: https://www.ssllabs.com/ssltest/
```

---

## 15. Quick-Reference Checklist

Copy this checklist into your project's security review process:

### PHP Backend

- [ ] All `$_GET`/`$_POST`/`$_REQUEST` inputs are validated with `filter_input()`
- [ ] All database queries use prepared statements (PDO/MySQLi)
- [ ] All output is escaped with `htmlspecialchars(ENT_QUOTES, 'UTF-8')` before rendering
- [ ] CSRF tokens present in all state-changing forms and AJAX requests
- [ ] File uploads validate MIME type via `finfo`, reject `.php` / executable extensions
- [ ] Uploaded files stored outside web root or in PHP-execution-blocked directory
- [ ] Passwords hashed with `password_hash(PASSWORD_ARGON2ID)`
- [ ] Sessions use `HttpOnly`, `Secure`, `SameSite=Strict` cookies
- [ ] `session_regenerate_id(true)` called on login
- [ ] `eval()`, `exec()`, `system()` — removed or strictly controlled
- [ ] No hardcoded secrets in source code or version control
- [ ] `display_errors = Off` in production `php.ini`
- [ ] `expose_php = Off` in `php.ini`
- [ ] `open_basedir` configured in `php.ini`
- [ ] Dangerous functions disabled via `disable_functions`
- [ ] Error handling returns generic messages to users; details go to logs only

### JavaScript / jQuery Frontend

- [ ] jQuery version ≥ 3.7.x (no known XSS CVEs)
- [ ] `.html()` replaced with `.text()` for plain text, or DOMPurify used for HTML
- [ ] No `eval()`, `document.write()`, or `Function()` constructor with dynamic strings
- [ ] `location.hash` / `location.search` values never inserted as raw HTML
- [ ] `postMessage` handlers validate `event.origin`
- [ ] All CDN scripts use SRI `integrity` attribute
- [ ] No API keys, passwords, or tokens in front-end JS files
- [ ] CSRF token sent with every AJAX POST/PUT/DELETE request

### HTTP & Server

- [ ] `X-Frame-Options: SAMEORIGIN` header set
- [ ] `X-Content-Type-Options: nosniff` header set
- [ ] `Strict-Transport-Security` header set (HTTPS only)
- [ ] `Content-Security-Policy` defined without `unsafe-eval`; uses nonces for inline scripts
- [ ] `Referrer-Policy` set
- [ ] `Permissions-Policy` restricts unused browser features
- [ ] Server version hidden (`server_tokens off` / `ServerTokens Prod`)
- [ ] Dot-files and sensitive config files blocked by web server
- [ ] TLS 1.2+ only; TLS 1.0 and 1.1 disabled; strong cipher suites only

### Dependencies & CI/CD

- [ ] `composer audit` passes with no high/critical advisories
- [ ] `npm audit --audit-level=high` passes
- [ ] SAST tool (Psalm/PHPStan/Semgrep) integrated into CI pipeline
- [ ] Secrets scanner (truffleHog/gitleaks) runs on every commit
- [ ] Dependencies are pinned to exact versions and reviewed on updates
- [ ] OWASP ZAP or Burp Suite scan run before each major release

---

## References

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP PHP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/PHP_Configuration_Cheat_Sheet.html)
- [OWASP XSS Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)
- [OWASP CSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)
- [Mozilla Web Security Guidelines](https://infosec.mozilla.org/guidelines/web_security)
- [DOMPurify](https://github.com/cure53/DOMPurify)
- [Content Security Policy — MDN](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP)
