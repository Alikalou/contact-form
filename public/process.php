<?php
declare(strict_types=1);

// Start session for CSRF
session_start();

// Allow GET to provide a CSRF token, POST to process submissions.
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
header('Content-Type: application/json; charset=utf-8');

// Utility: JSON response with status code
function json_response(array $data, int $status = 200): void {
  http_response_code($status);
  echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
  exit;
}

// Generate and return CSRF token on GET
if ($method === 'GET') {
  if (empty($_SESSION['csrf_token'])) {
    $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
  }
  json_response(['csrf_token' => $_SESSION['csrf_token']]);
}

// Only accept POST for submissions
if ($method !== 'POST') {
  json_response(['error' => 'Method not allowed'], 405);
}

// Basic anti-bot honeypot
if (!empty($_POST['website'] ?? '')) {
  json_response(['error' => 'Bad request'], 400);
}

// CSRF check
$csrf = $_POST['csrf_token'] ?? '';
if (!$csrf || !hash_equals($_SESSION['csrf_token'] ?? '', $csrf)) {
  json_response(['error' => 'Invalid CSRF token'], 419);
}

// Collect and trim inputs
$name    = trim((string)($_POST['name'] ?? ''));
$email   = trim((string)($_POST['email'] ?? ''));
$message = trim((string)($_POST['message'] ?? ''));

// Server-side validation
$errors = [];
if ($name === '' || mb_strlen($name) > 80)       $errors['name'] = 'Name is required, max 80 chars.';
if ($email === '' || mb_strlen($email) > 120)    $errors['email'] = 'Email is required, max 120 chars.';
elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) $errors['email'] = 'Email format is invalid.';
if ($message === '' || mb_strlen($message) > 2000)$errors['message'] = 'Message is required, max 2000 chars.';

if ($errors) json_response(['errors' => $errors], 422);

// Sanitization for storage (defense in depth)
$safeName    = filter_var($name, FILTER_SANITIZE_SPECIAL_CHARS);
$safeEmail   = filter_var($email, FILTER_SANITIZE_EMAIL);
$safeMessage = str_replace(["\r\n", "\r"], "\n", (string)$message); // normalize newlines

// Prepare line for append (tab-separated, ISO 8601 timestamp)
$record = implode("\t", [
  (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('c'),
  $safeName,
  $safeEmail,
  preg_replace("/\t+/", " ", $safeMessage) // remove tabs inside message
]) . "\n";

// Ensure storage dir exists and is writable
$storageDir = dirname(__DIR__) . DIRECTORY_SEPARATOR . 'storage';
$filePath   = $storageDir . DIRECTORY_SEPARATOR . 'messages.txt';

if (!is_dir($storageDir) && !mkdir($storageDir, 0775, true)) {
  json_response(['error' => 'Server storage unavailable'], 500);
}

// Append with file locking to avoid race conditions
$fp = @fopen($filePath, 'ab');
if (!$fp) json_response(['error' => 'Server cannot write data'], 500);

if (!flock($fp, LOCK_EX)) { fclose($fp); json_response(['error' => 'Server busy'], 503); }
fwrite($fp, $record);
flock($fp, LOCK_UN);
fclose($fp);

// Success response
json_response(['ok' => true, 'message' => 'Thank you! Your message has been received.'], 201);
