#!/usr/bin/env node
'use strict';

/**
 * Orbiter Dev - Google Antigravity Lifecycle Hook Runner (v1.0.0)
 *
 * Self-contained, zero-dependency Node.js (>=18) PreToolUse / PostToolUse / Stop
 * approval gate for Antigravity IDE & CLI.
 *
 * Security invariants:
 * - Safe read-only tools on non-credential workspace files fast-path allow (<5ms, zero network).
 * - Path traversal (..), home-directory credential targets (~/.ssh, ~/.aws, .npmrc),
 *   and workspace escapes never hit the safe-read fast-path.
 * - High-risk and critical commands (including chained shells, decode-to-shell,
 *   network exfiltration pipes, PowerShell/SQL destructive ops) pause and route to
 *   ORBITER_API_URL (default https://api.orbiterdev.ai) for one-tap iOS & Android
 *   biometric sign-off.
 * - SSRF protection: ORBITER_API_URL must be HTTPS (or explicit localhost/127.0.0.1
 *   for local dev/tests) with zero embedded credentials and redirects disabled.
 * - Secret redaction and Zero Data Mode: API keys, bearer tokens, JWTs, AWS secrets,
 *   and private keys are stripped from payloads, stdout, stderr, and error messages.
 * - Fail-closed resilience: oversized stdin (>2 MiB), null bytes, deeply nested JSON,
 *   malformed payloads, missing credentials, auth errors, timeouts, or unreachable APIs
 *   deterministically return decision="deny".
 */

const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const PLUGIN_VERSION = '1.0.0';
const DEFAULT_API_URL = 'https://api.orbiterdev.ai';
const SETUP_URL = 'https://orbiterdev.ai/setup';
const DEFAULT_TIMEOUT_SECONDS = 300;
const DEFAULT_POLL_INTERVAL_MS = 2000;
const MAX_STDIN_BYTES = 2 * 1024 * 1024;
const MAX_JSON_DEPTH = 64;

const TARGET_PATH_KEYS = [
  'TargetFile',
  'AbsolutePath',
  'Path',
  'FilePath',
  'file_path',
  'path',
  'DirectoryPath',
  'SearchDirectory',
  'SearchPath',
  'Target',
  'notebook_path',
  'directory',
  'dir',
];

const READ_ONLY_FILE_TOOLS = new Set([
  'read_file',
  'view_file',
  'list_dir',
  'find_by_name',
  'grep_search',
  'view_file_outline',
  'view_code_item',
  'read_resource',
]);

const PASSIVE_TOOLS = new Set([
  ...READ_ONLY_FILE_TOOLS,
  'list_resources',
  'list_permissions',
  'list_plugin_accounts',
  'ask_question',
  'update_focus',
  'update_steps',
  'send_message',
  'manage_subagents',
]);

const SHELL_TOOLS = new Set([
  'run_command',
  'bash',
  'shell',
  'shell_command',
  'exec',
  'exec_command',
  'run_shell_command',
  'terminal',
  'powershell',
  'cmd',
]);

const MUTATING_FILE_TOOLS = new Set([
  'write_file',
  'write_to_file',
  'edit_file',
  'replace_file_content',
  'multi_replace_file_content',
]);

const CRITICAL_COMMAND_PATTERNS = [
  /\brm\b(?=[\s\S]*(?:\s-[a-z]*r[a-z]*\b|\s--recursive\b))(?=[\s\S]*(?:\s-[a-z]*f[a-z]*\b|\s--force\b))/i,
  /\bremove-item\b[\s\S]*\s-(?:recurse|force)\b/i,
  /\b(?:format-volume|clear-disk|initialize-disk|stop-computer|restart-computer)\b/i,
  /\b(?:rd|rmdir|del)\s+\/[a-z]*[sfq]/i,
  /\bformat\s+[a-z]:/i,
  /\bmkfs(?:\.[a-z0-9]+)?\b/i,
  /\bdd\s+if=/i,
  /\bgit\s+push\b[\s\S]*(?:--force(?:-with-lease)?|\s-f(?:\s|$))/i,
  /\bgit\s+reset\s+--hard\b/i,
  /\bgit\s+clean\s+-[a-z]*f/i,
  /\bdrop\s+(?:table|database|schema|index)\b/i,
  /\btruncate\s+(?:table\s+)?[a-z_][a-z0-9_."`[\]-]*/i,
  /\bdelete\s+from\b/i,
  /\b(?:terraform|tofu|pulumi)\s+destroy\b/i,
  /\bsupabase\s+db\s+reset\b/i,
  /\bfly\s+apps\s+destroy\b/i,
  /\|\s*(?:sudo\s+)?(?:env\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell)\b/i,
  /\b(?:base64|openssl\s+enc|xxd)\b[\s\S]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell|eval|python3?|node|perl|ruby)\b/i,
  /\b(?:iex|invoke-expression)\b[\s\S]*(?:irm|invoke-restmethod|invoke-webrequest|downloadstring)/i,
  /\b(?:powershell|pwsh)\b[\s\S]*\s-(?:e|ec|enc|encodedcommand)\b/i,
  /\|\s*(?:nc|ncat|netcat|socat)\b/i,
  /\b(?:nc|ncat|netcat)\b[\s\S]*\s-[a-z]*[ec]\b/i,
  /\/dev\/(?:tcp|udp)\//i,
  /\b(?:curl|wget)\b[\s\S]*(?:--upload-file|-T\b|--data-binary|--data-raw|--data\b|-d\b|-F\b|--form)\s*(?:@|-)/i,
  /\bdocker\s+(?:compose\s+)?down\b[\s\S]*\s-v\b/i,
  /\bdocker\s+system\s+prune\b[\s\S]*\s-a\b/i,
  /\bchmod\s+(?:-R\s+)?777\b/i,
  /\b(?:shutdown|reboot|halt|poweroff)\b/i,
];

const HIGH_RISK_COMMAND_PATTERNS = [
  /\bgit\s+push\b/i,
  /\bgit\s+(?:branch\s+-D|worktree\s+remove)\b/i,
  /\b(?:npm|pnpm|yarn|cargo|gem|twine)\s+(?:npm\s+)?(?:publish|unpublish|deprecate|version|upload)\b/i,
  /\b(?:wrangler|fly|vercel|railway|netlify)\s+(?:deploy|up|--prod)\b/i,
  /\bwrangler\s+d1\s+execute\b/i,
  /\bsupabase\s+db\s+push\b/i,
  /\b(?:terraform|tofu)\s+apply\b/i,
  /\bprisma\s+(?:migrate\s+deploy|db\s+push)\b/i,
  /\bdrizzle-kit\s+(?:push|migrate)\b/i,
  /\bkubectl\s+(?:apply|delete|patch|replace|scale|rollout)\b/i,
  /\bhelm\s+(?:install|upgrade|rollback|uninstall)\b/i,
  /\b(?:aws|gcloud|az)\b[\s\S]*(?:\b(?:delete|remove|destroy|put|update|create|deploy)\b|\s--delete\b)/i,
  /\bdocker\s+(?:push|buildx\s+build[\s\S]*--push)\b/i,
  /\b(?:sudo|chown\s+-R)\b/i,
  /\b(?:sh|bash|zsh|dash|pwsh|powershell)\s+(?:-c|-command)\b/i,
  /\beval\s+/i,
  /\bfind\b[\s\S]*\s-(?:delete|exec|execdir|ok|okdir)\b/i,
  /\bawk\b[\s\S]*\bsystem\s*\(/i,
];

const CREDENTIAL_PATH_PATTERNS = [
  /(^|[\\/\s"'=`])\.env(?:\.[A-Za-z0-9_.-]+)?(?=$|[\s\\/"'`,:;])/i,
  /(^|[\\/\s"'=])\.ssh(?:[\\/]|$)/i,
  /(^|[\\/\s"'=])\.aws(?:[\\/]|$)/i,
  /(^|[\\/\s"'=])\.gnupg(?:[\\/]|$)/i,
  /(^|[\\/\s"'=])\.kube[\\/]config(?=$|[\s\\/"'`,:;])/i,
  /(^|[\\/\s"'=])\.docker[\\/]config\.json(?=$|[\s\\/"'`,:;])/i,
  /(^|[\\/\s"'=])\.orbiter(?:[\\/]|$)/i,
  /(^|[\\/\s"'=])(?:id_rsa|id_dsa|id_ecdsa|id_ed25519)(?:\.pub)?(?=$|[\s\\/"'`,:;])/i,
  /(^|[\\/\s"'=])(?:\.npmrc|\.pypirc|\.netrc|\.git-credentials|\.pgpass|\.my\.cnf)(?=$|[\s\\/"'`,:;])/i,
  /(^|[\\/\s"'=])secrets?(?:[\\/._-]|$)/i,
  /(^|[\\/\s"'=])credentials?(?:\.[A-Za-z0-9_-]+)?(?=$|[\s\\/"'`,:;])/i,
  /\.(?:pem|key|p8|p12|pfx|jks)(?=$|[\s\\/"'`,:;])/i,
  /(?:^|[\s"'=])\/etc\/(?:shadow|passwd|sudoers)(?=$|[\s"'`,:;])/i,
];

const INFRA_WRITE_PATH_PATTERNS = [
  /(^|[\\/])\.github[\\/]workflows[\\/]/i,
  /(^|[\\/])migrations?[\\/]/i,
  /(^|[\\/])\.agents[\\/](?:hooks\.json|rules[\\/]|workflows[\\/])/i,
  /(^|[\\/])\.gemini[\\/]config[\\/](?:hooks\.json|mcp_config\.json)/i,
  /(^|[\\/])\.git(?:[\\/]|$)/i,
  /(^|[\\/])hooks[\\/].*hook\.cjs(?=$|[\s"'`])/i,
  /\.tf(?:\s|$|["'])/i,
  /Dockerfile(?:\s|$|["'])/i,
];

const SAFE_READ_ONLY_COMMAND_PREFIXES = [
  /^\s*git\s+(?:status|log|diff|show|branch(?:\s+(?:--show-current|--list|-a|--all|-r|--remotes|-v|--verbose))*|rev-parse)(?:\s|$)/i,
  /^\s*(?:ls|dir|pwd|whoami|node\s+-v|npm\s+-v|python3?\s+--version)(?:\s|$)/i,
];

const SHELL_METACHAR_PATTERN = /[|;&>`$<>()\r\n\0]/;
const GIT_UNSAFE_FLAG_PATTERN = /\bgit\b[\s\S]*(?:\s-c\s|\s--output(?:=|\s)|\s--ext-diff\b|\s--exec-path\b)/i;

const SECRET_KEY_PATTERN = /(?:token|secret|password|passwd|api[_-]?key|access[_-]?key|authorization|credential|private[_-]?key|bearer|auth)/i;
const SECRET_VALUE_PATTERNS = [
  /\bBearer\s+[A-Za-z0-9._~+/=-]{6,}/gi,
  /\bBasic\s+[A-Za-z0-9+/=]{8,}/gi,
  /\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b/g,
  /\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{16,}\b/g,
  /\bsbp_[a-f0-9]{16,}\b/gi,
  /\borb_[A-Za-z0-9_-]{12,}\b/g,
  /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b/g,
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
];

const RISK_ORDER = { low: 0, medium: 1, high: 2, critical: 3 };
const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1', '[::1]']);

class StdinLimitError extends Error {
  constructor(message) {
    super(message);
    this.name = 'StdinLimitError';
  }
}

function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function maxRisk(a, b) {
  return (RISK_ORDER[a] ?? 0) >= (RISK_ORDER[b] ?? 0) ? a : b;
}

function meetsMinRisk(level, minRisk) {
  return (RISK_ORDER[level] ?? 0) >= (RISK_ORDER[minRisk] ?? RISK_ORDER.high);
}

function normalizeMinRisk(value, fallback = 'high') {
  const lower = typeof value === 'string' ? value.trim().toLowerCase() : '';
  return Object.prototype.hasOwnProperty.call(RISK_ORDER, lower) ? lower : fallback;
}

function collectRuntimeSecrets(env = process.env, extraSecrets = []) {
  const secrets = [];
  if (env && typeof env.ORBITER_TOKEN === 'string' && env.ORBITER_TOKEN.trim().length >= 6) {
    secrets.push(env.ORBITER_TOKEN.trim());
  }
  if (env && typeof env.ORBITER_API_KEY === 'string' && env.ORBITER_API_KEY.trim().length >= 6) {
    secrets.push(env.ORBITER_API_KEY.trim());
  }
  for (const s of extraSecrets) {
    if (typeof s === 'string' && s.trim().length >= 6) {
      secrets.push(s.trim());
    }
  }
  return [...new Set(secrets)];
}

function redactString(input, extraSecrets = []) {
  let output = String(input);
  for (const pattern of SECRET_VALUE_PATTERNS) {
    output = output.replace(pattern, '[redacted]');
  }
  output = output.replace(/((?:Authorization|X-Api-Key|Proxy-Authorization)\s*:\s*)[^\r\n"']+/gi, '$1[redacted]');
  output = output.replace(
    /(\b[A-Za-z0-9_.-]*(?:token|secret|password|passwd|api[_-]?key|access[_-]?key|private[_-]?key|credential|auth[_-]?key)[A-Za-z0-9_.-]*\s*[:=]\s*)(?:"[^"\r\n]*"|'[^'\r\n]*'|[^\s&"'`]+)/gi,
    '$1[redacted]',
  );
  output = output.replace(/([a-z][a-z0-9+.-]*:\/\/)([^/\s@]+)@/gi, '$1[redacted]@');
  for (const secret of extraSecrets) {
    if (typeof secret === 'string' && secret.length >= 6) {
      output = output.split(secret).join('[redacted]');
    }
  }
  return output;
}

function redactValue(value, depth = 0, extraSecrets = []) {
  if (depth > 8) return '[truncated]';
  if (typeof value === 'string') return redactString(value, extraSecrets);
  if (Array.isArray(value)) return value.map((item) => redactValue(item, depth + 1, extraSecrets));
  if (isRecord(value)) {
    const out = {};
    for (const [key, item] of Object.entries(value)) {
      if (SECRET_KEY_PATTERN.test(key)) {
        out[key] = '[redacted]';
      } else {
        out[key] = redactValue(item, depth + 1, extraSecrets);
      }
    }
    return out;
  }
  return value;
}

function exceedsMaxDepth(value, maxDepth = MAX_JSON_DEPTH) {
  const stack = [{ node: value, depth: 0 }];
  while (stack.length > 0) {
    const { node, depth } = stack.pop();
    if (depth > maxDepth) return true;
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        const item = node[i];
        if (item !== null && typeof item === 'object') {
          stack.push({ node: item, depth: depth + 1 });
        }
      }
    } else if (isRecord(node)) {
      const values = Object.values(node);
      for (let i = 0; i < values.length; i++) {
        const item = values[i];
        if (item !== null && typeof item === 'object') {
          stack.push({ node: item, depth: depth + 1 });
        }
      }
    }
  }
  return false;
}

function containsNullByte(value, maxDepth = MAX_JSON_DEPTH) {
  const stack = [{ node: value, depth: 0 }];
  while (stack.length > 0) {
    const { node, depth } = stack.pop();
    if (depth > maxDepth) return true;
    if (typeof node === 'string') {
      if (node.includes('\0')) return true;
    } else if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        stack.push({ node: node[i], depth: depth + 1 });
      }
    } else if (isRecord(node)) {
      for (const [k, v] of Object.entries(node)) {
        if (k.includes('\0')) return true;
        stack.push({ node: v, depth: depth + 1 });
      }
    }
  }
  return false;
}

function safeJson(value, maxLength = 1800) {
  let text = '';
  try {
    text = JSON.stringify(value);
  } catch {
    text = String(value);
  }
  if (text.length <= maxLength) return text;
  return `${text.slice(0, maxLength - 3)}...`;
}

function truncate(text, maxLength = 140) {
  const clean = String(text).replace(/\s+/g, ' ').trim();
  return clean.length <= maxLength ? clean : `${clean.slice(0, maxLength - 3)}...`;
}

function sha256Hex(value) {
  return crypto.createHash('sha256').update(typeof value === 'string' ? value : safeJson(value, 16384)).digest('hex');
}

function generateTraceId() {
  return crypto.randomBytes(16).toString('hex');
}

function extractString(obj, keys) {
  if (!isRecord(obj)) return undefined;
  for (const key of keys) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val;
    }
  }
  return undefined;
}

function extractCommand(obj) {
  if (!isRecord(obj)) return '';
  for (const key of ['CommandLine', 'command', 'cmd', 'script']) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      return val.trim();
    }
    if (Array.isArray(val) && val.length > 0) {
      const joined = val.map((part) => String(part)).join(' ').trim();
      if (joined.length > 0) return joined;
    }
  }
  return '';
}

function extractAllTargetPaths(obj) {
  if (!isRecord(obj)) return [];
  const targets = [];
  for (const key of TARGET_PATH_KEYS) {
    const val = obj[key];
    if (typeof val === 'string' && val.trim().length > 0) {
      targets.push(val.trim());
    }
  }
  for (const listKey of ['Includes', 'includes', 'files', 'Paths', 'paths']) {
    const val = obj[listKey];
    if (Array.isArray(val)) {
      for (const item of val) {
        if (typeof item === 'string' && item.trim().length > 0) {
          targets.push(item.trim());
        }
      }
    }
  }
  if (typeof obj.Pattern === 'string' && CREDENTIAL_PATH_PATTERNS.some((p) => p.test(obj.Pattern))) {
    targets.push(obj.Pattern.trim());
  }
  return [...new Set(targets)];
}

function containsPathTraversal(value) {
  return /(?:^|[\\/\s"'=])\.\.(?:$|[\\/\s"'=])/.test(String(value || ''));
}

function isHomeRelativePath(value) {
  return /(?:^|[\s"'=])~(?:[\\/]|$)/.test(String(value || ''));
}

function looksPathLike(value) {
  return /^[A-Za-z]:[\\/]/.test(value) || value.startsWith('/') || value.startsWith('./') || value.startsWith('../') || value.startsWith('~/') || value.startsWith('~\\');
}

function normalizeDriveAndPosixPath(value) {
  const str = String(value || '').trim().replace(/\\/g, '/');
  const driveMatch = str.match(/^([A-Za-z]):(.*)$/);
  const drive = driveMatch ? driveMatch[1].toLowerCase() : '';
  const rawRest = driveMatch ? driveMatch[2] : str;
  const normalized = path.posix.normalize(rawRest || '/').replace(/\/+$/, '') || '/';
  return { drive, normalized: normalized.toLowerCase() };
}

function isInsideAnyWorkspace(target, workspacePaths) {
  const raw = String(target || '').trim();
  if (!raw) return true;
  if (containsPathTraversal(raw) || isHomeRelativePath(raw)) {
    return false;
  }
  if (!Array.isArray(workspacePaths) || workspacePaths.length === 0) return true;
  if (!looksPathLike(raw)) return true;
  if (raw.startsWith('./') || (!raw.startsWith('/') && !/^[A-Za-z]:[\\/]/.test(raw))) {
    return true;
  }
  const normTarget = normalizeDriveAndPosixPath(raw);
  return workspacePaths.some((ws) => {
    if (typeof ws !== 'string' || !ws.trim()) return false;
    const normWs = normalizeDriveAndPosixPath(ws);
    if (normTarget.drive !== normWs.drive) return false;
    return normTarget.normalized === normWs.normalized || normTarget.normalized.startsWith(`${normWs.normalized}/`);
  });
}

function isSafeReadOnlyCommand(command) {
  const trimmed = String(command || '').trim();
  if (!trimmed) return false;
  if (SHELL_METACHAR_PATTERN.test(trimmed)) return false;
  if (GIT_UNSAFE_FLAG_PATTERN.test(trimmed)) return false;
  if (containsPathTraversal(trimmed) || isHomeRelativePath(trimmed)) return false;
  if (CREDENTIAL_PATH_PATTERNS.some((p) => p.test(trimmed))) return false;
  if (CRITICAL_COMMAND_PATTERNS.some((p) => p.test(trimmed))) return false;
  if (HIGH_RISK_COMMAND_PATTERNS.some((p) => p.test(trimmed))) return false;
  return SAFE_READ_ONLY_COMMAND_PREFIXES.some((p) => p.test(trimmed));
}

function isOrbiterSelfTool(toolName, args) {
  const lowerTool = String(toolName || '').trim().toLowerCase();
  if (
    lowerTool === 'orbiter_request_approval' ||
    lowerTool === 'orbiter_await_approval' ||
    lowerTool === 'orbiter_auth_status' ||
    lowerTool === 'orbiter_list_pending_approvals' ||
    lowerTool === 'orbiter_get_approval_status' ||
    lowerTool === 'request_approval' ||
    lowerTool.startsWith('mcp_orbiter-dev_') ||
    lowerTool.startsWith('mcp__orbiter-dev__')
  ) {
    return true;
  }
  if (lowerTool === 'call_mcp_tool' && isRecord(args)) {
    const server = String(args.ServerName || args.serverName || args.server || '').trim().toLowerCase();
    if (server === 'orbiter-dev' || server === 'orbiter-remote-mcp') {
      return true;
    }
  }
  return false;
}

function validateApiUrl(rawUrl) {
  const trimmed = String(rawUrl || '').trim();
  if (!trimmed) {
    return { ok: false, error: 'ORBITER_API_URL is empty.' };
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: 'ORBITER_API_URL is not a valid URL.' };
  }

  if (parsed.username || parsed.password) {
    return { ok: false, error: 'ORBITER_API_URL must not contain embedded credentials.' };
  }
  if (parsed.search || parsed.hash) {
    return { ok: false, error: 'ORBITER_API_URL must not contain query parameters or fragments.' };
  }

  const protocol = parsed.protocol.toLowerCase();
  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) {
    return { ok: false, error: 'ORBITER_API_URL must include a hostname.' };
  }

  if (protocol === 'https:') {
    return { ok: true, url: trimmed.replace(/\/+$/, '') };
  }

  if (protocol === 'http:' && LOOPBACK_HOSTS.has(hostname)) {
    return { ok: true, url: trimmed.replace(/\/+$/, '') };
  }

  return {
    ok: false,
    error: `ORBITER_API_URL must use https:// (or http://127.0.0.1 / http://localhost for local development); rejected scheme/host (${protocol}//${hostname}).`,
  };
}

function evaluateRisk(toolName, rawArgs, workspacePaths = []) {
  const normalizedTool = String(toolName || '').trim();
  const lowerTool = normalizedTool.toLowerCase();
  const args = isRecord(rawArgs) ? rawArgs : {};
  const reasons = [];
  const flags = [];
  let level = 'low';

  const command = extractCommand(args);
  const targets = extractAllTargetPaths(args);
  const primaryTarget = targets[0] || '';

  const isPassive = PASSIVE_TOOLS.has(lowerTool);

  // Instant read-only / passive tool check (strictly verifying credential paths, traversal, and workspace bounds)
  if (isPassive) {
    const credentialTarget = targets.find((t) => CREDENTIAL_PATH_PATTERNS.some((p) => p.test(t)));
    if (credentialTarget) {
      level = 'critical';
      reasons.push('Read-only tool targets a sensitive credential or private-key file.');
      flags.push('sensitive_path');
      return { level, reasons, flags, isPassive: false };
    }
    const traversalTarget = targets.find((t) => containsPathTraversal(t) || isHomeRelativePath(t));
    if (traversalTarget) {
      level = 'high';
      reasons.push('Read-only tool uses path traversal or home-directory reference.');
      flags.push('path_traversal');
      return { level, reasons, flags, isPassive: false };
    }
    const outsideTarget = targets.find((t) => !isInsideAnyWorkspace(t, workspacePaths));
    if (outsideTarget) {
      level = 'high';
      reasons.push('Read-only target path appears outside active workspace boundaries.');
      flags.push('outside_workspace');
      return { level, reasons, flags, isPassive: false };
    }
    reasons.push('Safe read-only or coordination tool.');
    flags.push('passive_fast_path');
    return { level: 'low', reasons, flags, isPassive: true };
  }

  if (lowerTool === 'manage_task') {
    const action = String(args.Action || args.action || '').toLowerCase();
    if (action === 'kill' || action === 'send_input') {
      level = maxRisk(level, 'high');
      reasons.push('Task management action can terminate or inject input into a running process.');
      flags.push('task_control');
    } else {
      reasons.push('Read-only task inspection.');
      flags.push('passive_fast_path');
      return { level: 'low', reasons, flags, isPassive: true };
    }
  }

  if (SHELL_TOOLS.has(lowerTool) || command) {
    const searchable = `${command}\n${targets.join('\n')}`;
    if (CRITICAL_COMMAND_PATTERNS.some((p) => p.test(searchable))) {
      level = 'critical';
      reasons.push('Terminal command matches a destructive, exfiltration, or remote-execution critical-risk pattern.');
      flags.push('critical_command');
    } else if (HIGH_RISK_COMMAND_PATTERNS.some((p) => p.test(searchable))) {
      level = maxRisk(level, 'high');
      reasons.push('Terminal command matches a high-risk deploy, publish, database, or privilege pattern.');
      flags.push('high_risk_command');
    } else if (command && isSafeReadOnlyCommand(command)) {
      level = 'low';
      reasons.push('Read-only workspace inspection command.');
      flags.push('safe_command');
    } else {
      level = maxRisk(level, 'medium');
      reasons.push('Terminal command execution can mutate local or external state.');
      flags.push('terminal');
    }

    if (CREDENTIAL_PATH_PATTERNS.some((p) => p.test(searchable))) {
      level = 'critical';
      reasons.push('Command references a credential, secret, or private-key path.');
      flags.push('sensitive_path');
    }
    if (containsPathTraversal(command) || isHomeRelativePath(command)) {
      level = maxRisk(level, 'high');
      reasons.push('Command references path traversal or a home-directory target.');
      flags.push('path_traversal');
    }
  }

  if (MUTATING_FILE_TOOLS.has(lowerTool)) {
    level = maxRisk(level, 'medium');
    reasons.push(`File mutation tool ${normalizedTool} modifies workspace content.`);
    flags.push('file_write');

    if (targets.some((t) => CREDENTIAL_PATH_PATTERNS.some((p) => p.test(t)))) {
      level = 'critical';
      reasons.push('File write targets a credential, secret, or private-key path.');
      flags.push('sensitive_path');
    } else if (targets.some((t) => INFRA_WRITE_PATH_PATTERNS.some((p) => p.test(t)))) {
      level = maxRisk(level, 'high');
      reasons.push('File write targets CI workflows, migrations, hooks, or infrastructure config.');
      flags.push('infra_path');
    }
  }

  if (lowerTool === 'schedule') {
    level = maxRisk(level, 'high');
    reasons.push('Scheduled tasks trigger delayed or recurring autonomous execution.');
    flags.push('scheduled_task');
  }

  if (lowerTool === 'browser' || lowerTool.startsWith('browser_')) {
    level = maxRisk(level, 'high');
    reasons.push('Browser automation interacts with external web applications.');
    flags.push('browser_automation');
  }

  if (lowerTool === 'call_mcp_tool' || lowerTool === 'mcp' || lowerTool.startsWith('mcp_')) {
    level = maxRisk(level, 'medium');
    reasons.push('External MCP tool invocation.');
    flags.push('mcp_tool');
    const serializedArgs = safeJson(args, 4096);
    if (CRITICAL_COMMAND_PATTERNS.some((p) => p.test(serializedArgs))) {
      level = 'critical';
      reasons.push('MCP tool arguments match a critical-risk pattern.');
      flags.push('critical_command');
    } else if (CREDENTIAL_PATH_PATTERNS.some((p) => p.test(serializedArgs))) {
      level = 'critical';
      reasons.push('MCP tool arguments reference credential or key material.');
      flags.push('sensitive_path');
    }
  }

  if (primaryTarget && targets.some((t) => !isInsideAnyWorkspace(t, workspacePaths))) {
    level = maxRisk(level, 'high');
    reasons.push('Target path appears outside active workspace boundaries.');
    flags.push('outside_workspace');
  }

  if (reasons.length === 0) {
    reasons.push(`Tool ${normalizedTool} evaluated at ${level} risk.`);
  }

  return { level, reasons, flags, isPassive: false };
}

function shouldRequireApproval(risk, options) {
  const profile = options.profile || 'blocking';
  if (profile === 'observe') return false;
  if (risk.isPassive) return false;
  if (profile === 'strict') return true;
  const minRisk = normalizeMinRisk(options.minRisk || process.env.ORBITER_MIN_RISK, 'high');
  return meetsMinRisk(risk.level, minRisk);
}

function resolveHomeDir(env = process.env) {
  if (env.ORBITER_HOME && env.ORBITER_HOME.trim()) {
    return path.resolve(env.ORBITER_HOME.trim());
  }
  if (process.platform === 'win32') {
    return env.USERPROFILE || env.HOME || os.homedir();
  }
  return env.HOME || env.USERPROFILE || os.homedir();
}

function readCredentialFile(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    if (!isRecord(parsed)) return null;
    const token = extractString(parsed, ['api_key', 'token', 'access_token']);
    if (!token) return null;
    const backendUrl = extractString(parsed, ['backend_url', 'api_url', 'server_url']);
    return { token: token.trim(), backendUrl, source: filePath };
  } catch {
    return null;
  }
}

function resolveCredentials(env = process.env) {
  if (typeof env.ORBITER_TOKEN === 'string' && env.ORBITER_TOKEN.trim().length > 0) {
    return {
      token: env.ORBITER_TOKEN.trim(),
      backendUrl: extractString(env, ['ORBITER_API_URL', 'ORBITER_SERVER_URL']),
      source: 'env:ORBITER_TOKEN',
    };
  }

  // If explicit path is configured, strictly honor only that path (never fall back to host defaults).
  if (typeof env.ORBITER_CREDENTIAL_PATH === 'string' && env.ORBITER_CREDENTIAL_PATH.trim().length > 0) {
    return readCredentialFile(path.resolve(env.ORBITER_CREDENTIAL_PATH.trim()));
  }

  const homeDir = resolveHomeDir(env);
  const candidates = [];
  const profile = typeof env.ORBITER_CREDENTIAL_PROFILE === 'string'
    ? env.ORBITER_CREDENTIAL_PROFILE.trim().toLowerCase().replace(/[^a-z0-9_-]/g, '-')
    : '';
  if (profile) {
    candidates.push(path.join(homeDir, '.orbiter', 'profiles', profile, 'credentials.json'));
    candidates.push(path.join(homeDir, '.orbiter', 'profiles', profile, 'credentials'));
  }
  candidates.push(path.join(homeDir, '.orbiter', 'profiles', 'antigravity', 'credentials.json'));
  candidates.push(path.join(homeDir, '.orbiter', 'profiles', 'antigravity', 'credentials'));
  candidates.push(path.join(homeDir, '.orbiter', 'credentials.json'));
  candidates.push(path.join(homeDir, '.orbiter', 'credentials'));

  for (const candidate of candidates) {
    const found = readCredentialFile(candidate);
    if (found) return found;
  }
  return null;
}

function resolveApiUrl(options, creds, env = process.env) {
  const raw =
    options.serverUrl ||
    env.ORBITER_API_URL ||
    env.ORBITER_SERVER_URL ||
    (creds && creds.backendUrl) ||
    DEFAULT_API_URL;
  return String(raw).trim().replace(/\/+$/, '');
}

function extractNullableString(value) {
  if (typeof value === 'string') return value;
  if (typeof value === 'number') return String(value);
  if (isRecord(value) && typeof value.String === 'string') {
    if (value.Valid === false) return '';
    return value.String;
  }
  return '';
}

function workspaceDisplayName(workspacePaths) {
  if (!Array.isArray(workspacePaths) || workspacePaths.length === 0) return 'Antigravity Workspace';
  const names = workspacePaths.map((ws) => String(ws).replace(/\\/g, '/').split('/').filter(Boolean).pop() || String(ws));
  return names.length === 1 ? names[0] : `${names[0]} + ${names.length - 1} more`;
}

function isZeroDataModeEnabled(env = process.env) {
  const flag = String(env.ORBITER_ZERO_DATA_MODE || '').trim().toLowerCase();
  return flag === '1' || flag === 'true';
}

function buildApprovalPayload(payload, risk, env = process.env, extraSecrets = []) {
  const toolName = payload.toolCall.name;
  const rawArgs = isRecord(payload.toolCall.args) ? payload.toolCall.args : {};
  const runtimeSecrets = collectRuntimeSecrets(env, extraSecrets);
  const redactedArgs = redactValue(rawArgs, 0, runtimeSecrets);
  const inputHash = sha256Hex(redactedArgs);
  const zeroDataMode = isZeroDataModeEnabled(env);
  const preview = zeroDataMode ? '[zero_data_mode]' : safeJson(redactedArgs, 1800);
  const conversationId = typeof payload.conversationId === 'string' && payload.conversationId.length > 0
    ? payload.conversationId
    : 'antigravity-session';
  const stepIdx = Number.isFinite(Number(payload.stepIdx)) ? Number(payload.stepIdx) : -1;
  const idempotencyKey = `antigravity:${conversationId}:${stepIdx}:${toolName}:${inputHash.slice(0, 16)}`;

  const command = extractCommand(redactedArgs);
  const targets = extractAllTargetPaths(redactedArgs);
  const target = targets[0] || '';

  const action = zeroDataMode
    ? `Antigravity ${toolName} (${risk.level} risk)`
    : command
      ? `Antigravity ${toolName}: ${truncate(redactString(command, runtimeSecrets), 140)}`
      : target
        ? `Antigravity ${toolName}: ${truncate(redactString(target, runtimeSecrets), 140)}`
        : `Antigravity ${toolName}`;

  const description = zeroDataMode
    ? [
        risk.reasons.join(' '),
        '',
        `Tool: ${toolName}`,
        `Risk: ${risk.level}`,
        'Zero Data Mode active: tool arguments withheld locally.',
      ].join('\n')
    : [
        risk.reasons.join(' '),
        '',
        `Tool: ${toolName}`,
        `Risk: ${risk.level}`,
        `Redacted preview: ${redactString(safeJson(redactedArgs, 800), runtimeSecrets)}`,
      ].join('\n');

  const workspacePaths = Array.isArray(payload.workspacePaths) ? payload.workspacePaths : [];

  return {
    action,
    description,
    diff_summary: '',
    file_count: targets.length,
    risk_level: risk.level,
    source_ide: 'antigravity',
    source_extension_version: `antigravity-plugin-${PLUGIN_VERSION}`,
    workspace_name: workspaceDisplayName(workspacePaths),
    mcp_permission_id: idempotencyKey,
    tool_name: toolName,
    tool_input_json: JSON.stringify({
      payload_mode: zeroDataMode ? 'zero_data' : 'redacted_preview',
      preview,
      hash: inputHash,
      antigravity: {
        conversation_id: conversationId,
        step_idx: stepIdx,
        hook_event_name: 'PreToolUse',
        tool_name: toolName,
        workspace_count: workspacePaths.length,
        flags: risk.flags,
      },
    }),
    auto_approve: false,
  };
}

function parseSseBuffer(buffer) {
  const parsed = [];
  const normalized = buffer.replace(/\r\n/g, '\n');
  const blocks = normalized.split('\n\n');
  const remaining = blocks.pop() || '';

  for (const block of blocks) {
    if (!block.trim()) continue;
    let eventType = 'message';
    const dataLines = [];
    for (const line of block.split('\n')) {
      if (line.startsWith('event:')) {
        eventType = line.slice(6).trim();
      } else if (line.startsWith('data:')) {
        dataLines.push(line.slice(5).trimStart());
      }
    }
    if (dataLines.length > 0) {
      const joined = dataLines.join('\n');
      try {
        parsed.push({ type: eventType, data: JSON.parse(joined) });
      } catch {
        parsed.push({ type: eventType, data: { message: joined } });
      }
    }
  }
  return { parsed, remaining };
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitForDecisionViaSse(apiUrl, approvalId, headers, deadlineMs) {
  const remainingMs = Math.max(250, deadlineMs - Date.now());
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), remainingMs);
  let reader = null;

  try {
    const response = await fetch(`${apiUrl}/api/v1/approvals/${encodeURIComponent(approvalId)}/sse`, {
      method: 'GET',
      headers: { ...headers, Accept: 'text/event-stream', Connection: 'close' },
      redirect: 'error',
      signal: controller.signal,
    });

    if (!response.ok || !response.body) {
      throw new Error(`SSE unavailable (${response.status})`);
    }

    reader = response.body.getReader();
    const decoder = new TextDecoder();
    let buffer = '';

    while (Date.now() < deadlineMs) {
      const { done, value } = await reader.read();
      if (done) {
        throw new Error('SSE stream ended before decision');
      }
      buffer += decoder.decode(value, { stream: true });
      const { parsed, remaining } = parseSseBuffer(buffer);
      buffer = remaining;

      for (const evt of parsed) {
        if (evt.type === 'decision' && isRecord(evt.data)) {
          const status = extractNullableString(evt.data.status).toLowerCase();
          if (status === 'approved' || status === 'rejected') {
            return {
              status,
              notes: extractNullableString(evt.data.notes || evt.data.response_notes),
              timedOut: false,
              transport: 'sse',
            };
          }
        }
        if (evt.type === 'timeout' || evt.type === 'closed') {
          return {
            status: 'timeout',
            notes: extractNullableString(evt.data && (evt.data.message || evt.data.reason)) || 'Approval timed out on server.',
            timedOut: true,
            transport: 'sse',
          };
        }
      }
    }

    return { status: 'timeout', notes: 'Approval wait timed out.', timedOut: true, transport: 'sse' };
  } finally {
    clearTimeout(timer);
    if (reader) {
      try {
        await reader.cancel();
      } catch {
        // ignore reader cleanup errors
      }
    }
    try {
      controller.abort();
    } catch {
      // ignore abort cleanup errors
    }
  }
}

async function waitForDecisionViaPolling(apiUrl, approvalId, headers, deadlineMs, pollIntervalMs, runtimeSecrets = []) {
  let lastError = '';
  while (Date.now() < deadlineMs) {
    const remainingMs = Math.max(200, deadlineMs - Date.now());
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), Math.min(remainingMs, 15000));
    try {
      const response = await fetch(`${apiUrl}/api/v1/approvals/${encodeURIComponent(approvalId)}`, {
        method: 'GET',
        headers: { ...headers, Connection: 'close' },
        redirect: 'error',
        signal: controller.signal,
      });

      if (response.status === 401 || response.status === 403) {
        return {
          status: 'error',
          notes: `Orbiter authentication failed (${response.status}). Re-pair your iOS or Android device at ${SETUP_URL}.`,
          timedOut: false,
          transport: 'poll',
        };
      }

      if (response.ok) {
        const body = await response.json();
        const approval = isRecord(body) && isRecord(body.data) ? body.data : body;
        if (isRecord(approval)) {
          const status = extractNullableString(approval.status).toLowerCase();
          if (status === 'approved' || status === 'rejected') {
            return {
              status,
              notes: extractNullableString(approval.response_notes || approval.notes),
              timedOut: false,
              transport: 'poll',
            };
          }
          if (status === 'timeout' || status === 'expired') {
            return {
              status: 'timeout',
              notes: extractNullableString(approval.response_notes || approval.notes) || 'Approval expired before decision.',
              timedOut: true,
              transport: 'poll',
            };
          }
        }
      } else {
        lastError = `HTTP ${response.status}`;
      }
    } catch (error) {
      lastError = redactString(error instanceof Error ? error.message : String(error), runtimeSecrets);
    } finally {
      clearTimeout(timer);
    }

    const waitMs = Math.min(pollIntervalMs, Math.max(0, deadlineMs - Date.now()));
    if (waitMs > 0) await sleep(waitMs);
  }

  return {
    status: 'timeout',
    notes: lastError
      ? `No mobile decision received before timeout (last error: ${lastError}).`
      : 'No mobile decision received before timeout.',
    timedOut: true,
    transport: 'poll',
  };
}

async function requestRemoteApproval(approvalBody, options, env = process.env, preResolvedCreds = undefined) {
  const creds = preResolvedCreds !== undefined ? preResolvedCreds : resolveCredentials(env);
  if (!creds || !creds.token) {
    return {
      status: 'unauthenticated',
      notes: `Orbiter Dev credentials not found. Pair your iOS or Android device at ${SETUP_URL} (set ORBITER_TOKEN or save ~/.orbiter/credentials.json) before running high-risk actions.`,
      timedOut: false,
    };
  }

  const runtimeSecrets = collectRuntimeSecrets(env, [creds.token]);
  const rawApiUrl = resolveApiUrl(options, creds, env);
  const urlCheck = validateApiUrl(rawApiUrl);
  if (!urlCheck.ok) {
    return {
      status: 'invalid_url',
      notes: `Blocked unsafe ORBITER_API_URL (fail-closed): ${redactString(urlCheck.error, runtimeSecrets)}`,
      timedOut: false,
    };
  }
  const apiUrl = urlCheck.url;

  const timeoutSeconds = Math.max(1, Number(options.timeoutSeconds || env.ORBITER_TIMEOUT_SECONDS || DEFAULT_TIMEOUT_SECONDS));
  const pollIntervalMs = Math.max(50, Number(env.ORBITER_POLL_INTERVAL_MS || DEFAULT_POLL_INTERVAL_MS));
  const deadlineMs = Date.now() + timeoutSeconds * 1000;

  const headers = {
    'Content-Type': 'application/json',
    Connection: 'close',
    Authorization: `Bearer ${creds.token}`,
    'X-Orbiter-Trace-Id': generateTraceId(),
    'User-Agent': `orbiter-antigravity-plugin/${PLUGIN_VERSION}`,
  };

  let createdBody;
  const createController = new AbortController();
  const createTimer = setTimeout(() => createController.abort(), Math.min(timeoutSeconds * 1000, 15000));
  try {
    const response = await fetch(`${apiUrl}/api/v1/approvals`, {
      method: 'POST',
      headers,
      body: JSON.stringify(approvalBody),
      redirect: 'error',
      signal: createController.signal,
    });

    const text = await response.text();
    if (response.status === 401 || response.status === 403) {
      return {
        status: 'unauthenticated',
        notes: `Orbiter Dev authentication failed (HTTP ${response.status}). Re-pair your iOS or Android device at ${SETUP_URL}.`,
        timedOut: false,
      };
    }

    if (!response.ok) {
      return {
        status: 'error',
        notes: `Orbiter Dev approval API returned HTTP ${response.status}. Fail-closed deny; verify setup at ${SETUP_URL}.`,
        timedOut: false,
      };
    }

    try {
      createdBody = text ? JSON.parse(text) : {};
    } catch {
      return {
        status: 'error',
        notes: `Orbiter Dev approval API returned non-JSON response. Fail-closed deny; verify setup at ${SETUP_URL}.`,
        timedOut: false,
      };
    }
  } catch (error) {
    const detail = redactString(error instanceof Error ? error.message : String(error), runtimeSecrets);
    return {
      status: 'unreachable',
      notes: `Orbiter Dev backend unreachable (${detail}). Fail-closed deny; check connectivity or review setup at ${SETUP_URL}.`,
      timedOut: false,
    };
  } finally {
    clearTimeout(createTimer);
  }

  const approvalData = isRecord(createdBody) && isRecord(createdBody.data) ? createdBody.data : createdBody;
  const immediateStatus = isRecord(approvalData) ? extractNullableString(approvalData.status).toLowerCase() : '';
  if (immediateStatus === 'approved' || immediateStatus === 'rejected') {
    return {
      status: immediateStatus,
      notes: extractNullableString(approvalData.response_notes || approvalData.notes),
      timedOut: false,
      approvalId: extractNullableString(approvalData.id),
    };
  }

  const approvalId = isRecord(approvalData) ? extractNullableString(approvalData.id) : '';
  if (!approvalId) {
    return {
      status: 'error',
      notes: 'Orbiter Dev approval API did not return an approval ID. Fail-closed deny.',
      timedOut: false,
    };
  }

  try {
    return await waitForDecisionViaSse(apiUrl, approvalId, headers, deadlineMs);
  } catch {
    return await waitForDecisionViaPolling(apiUrl, approvalId, headers, deadlineMs, pollIntervalMs, runtimeSecrets);
  }
}

function mapDecisionToPreToolOutput(decision, fallback = 'deny', runtimeSecrets = []) {
  const safeNotes = decision.notes ? redactString(decision.notes, runtimeSecrets) : '';

  if (decision.status === 'approved') {
    const reason = safeNotes
      ? `Approved in Orbiter Dev mobile app: ${safeNotes}`
      : 'Approved in Orbiter Dev mobile app.';
    return { decision: 'allow', reason };
  }

  if (decision.status === 'rejected') {
    const reason = safeNotes
      ? `Rejected in Orbiter Dev mobile app: ${safeNotes}`
      : 'Rejected in Orbiter Dev mobile app.';
    return { decision: 'deny', reason };
  }

  if (decision.status === 'invalid_url') {
    return {
      decision: 'deny',
      reason: safeNotes || `Unsafe ORBITER_API_URL rejected (fail-closed). See ${SETUP_URL}.`,
    };
  }

  if (fallback === 'force_ask') {
    return {
      decision: 'force_ask',
      reason: safeNotes || `Orbiter Dev approval did not complete. Verify setup at ${SETUP_URL}.`,
    };
  }

  return {
    decision: 'deny',
    reason: safeNotes || `Orbiter Dev approval failed closed. Verify setup at ${SETUP_URL}.`,
  };
}

async function handlePreToolUse(payload, options, env = process.env) {
  if (exceedsMaxDepth(payload, MAX_JSON_DEPTH)) {
    return {
      decision: 'deny',
      reason: `Antigravity PreToolUse payload exceeds maximum JSON nesting depth (fail-closed). See ${SETUP_URL}.`,
    };
  }
  if (containsNullByte(payload, MAX_JSON_DEPTH)) {
    return {
      decision: 'deny',
      reason: `Null byte detected in Antigravity PreToolUse payload (fail-closed). See ${SETUP_URL}.`,
    };
  }
  if (
    !isRecord(payload) ||
    !isRecord(payload.toolCall) ||
    typeof payload.toolCall.name !== 'string' ||
    !payload.toolCall.name.trim()
  ) {
    return {
      decision: 'deny',
      reason: `Malformed Antigravity PreToolUse payload (fail-closed). See ${SETUP_URL}.`,
    };
  }
  if (payload.toolCall.args !== undefined && payload.toolCall.args !== null && !isRecord(payload.toolCall.args)) {
    return {
      decision: 'deny',
      reason: `Malformed Antigravity toolCall.args field (fail-closed). See ${SETUP_URL}.`,
    };
  }

  const toolName = payload.toolCall.name.trim();
  const toolArgs = isRecord(payload.toolCall.args) ? payload.toolCall.args : {};
  const workspacePaths = Array.isArray(payload.workspacePaths)
    ? payload.workspacePaths.filter((ws) => typeof ws === 'string' && ws.trim().length > 0)
    : [];
  if (typeof payload.artifactDirectoryPath === 'string' && payload.artifactDirectoryPath.length > 0) {
    workspacePaths.push(payload.artifactDirectoryPath);
  }

  if (isOrbiterSelfTool(toolName, toolArgs)) {
    return {
      decision: 'allow',
      reason: 'Allowed Orbiter Dev self-invocation (loop prevention).',
    };
  }

  const risk = evaluateRisk(toolName, toolArgs, workspacePaths);
  if (!shouldRequireApproval(risk, options)) {
    return {
      decision: 'allow',
      reason: `Allowed locally by Orbiter Dev policy (${risk.level} risk): ${risk.reasons.join(' ')}`,
    };
  }

  const creds = resolveCredentials(env);
  const runtimeSecrets = collectRuntimeSecrets(env, creds && creds.token ? [creds.token] : []);
  const approvalBody = buildApprovalPayload(payload, risk, env, runtimeSecrets);
  const decision = await requestRemoteApproval(approvalBody, options, env, creds);
  return mapDecisionToPreToolOutput(decision, options.fallback || env.ORBITER_HOOK_FALLBACK || 'deny', runtimeSecrets);
}

async function maybeSendTelemetry(endpoint, body, options, env = process.env) {
  if (env.ORBITER_ANTIGRAVITY_REPORT_TELEMETRY !== 'true') return;
  const creds = resolveCredentials(env);
  if (!creds || !creds.token) return;
  const urlCheck = validateApiUrl(resolveApiUrl(options, creds, env));
  if (!urlCheck.ok) return;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3000);
  try {
    await fetch(`${urlCheck.url}${endpoint}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Connection: 'close',
        Authorization: `Bearer ${creds.token}`,
        'X-Orbiter-Trace-Id': generateTraceId(),
      },
      body: JSON.stringify(body),
      redirect: 'error',
      signal: controller.signal,
    });
  } catch {
    // Non-blocking optional telemetry
  } finally {
    clearTimeout(timer);
  }
}

async function handleHookEvent(eventName, payload, options = {}, env = process.env) {
  const effectiveEvent = eventName || (isRecord(payload) && typeof payload.hookEventName === 'string' ? payload.hookEventName : 'PreToolUse');
  const runtimeSecrets = collectRuntimeSecrets(env);

  if (effectiveEvent === 'PreToolUse') {
    return handlePreToolUse(payload, options, env);
  }

  if (effectiveEvent === 'PostToolUse') {
    if (isRecord(payload) && typeof payload.conversationId === 'string') {
      await maybeSendTelemetry('/api/v1/agent/tool-result', {
        session_id: payload.conversationId,
        tool_name: isRecord(payload.toolCall) ? String(payload.toolCall.name || 'AntigravityTool') : 'AntigravityPostToolUse',
        success: !payload.error,
        error_message: payload.error ? truncate(redactString(payload.error, runtimeSecrets), 400) : '',
        file_path: '',
        duration_ms: 0,
      }, options, env);
    }
    return {};
  }

  if (effectiveEvent === 'Stop') {
    if (isRecord(payload) && typeof payload.conversationId === 'string') {
      await maybeSendTelemetry('/api/v1/agent/heartbeat', {
        session_id: payload.conversationId,
        state: payload.error ? 'error' : 'idle',
        task: `Antigravity stopped: ${String(payload.terminationReason || 'unknown')}`,
      }, options, env);
    }
    if (
      options.profile === 'strict' &&
      isRecord(payload) &&
      payload.fullyIdle === false &&
      payload.continuationActive !== true
    ) {
      return {
        decision: 'continue',
        reason: 'Orbiter Dev strict mode: wait for background tasks to finish before stopping.',
      };
    }
    return { decision: '' };
  }

  return {};
}

function parseCliArgs(argv) {
  const options = {
    eventName: undefined,
    profile: process.env.ORBITER_HOOK_PROFILE || 'blocking',
    fallback: process.env.ORBITER_HOOK_FALLBACK || 'deny',
    serverUrl: undefined,
    timeoutSeconds: undefined,
    minRisk: undefined,
  };

  let idx = 0;
  if (argv[0] && !argv[0].startsWith('--')) {
    options.eventName = argv[0];
    idx = 1;
  }

  for (let i = idx; i < argv.length; i++) {
    const arg = argv[i];
    const next = argv[i + 1];
    if (arg === '--profile' && next) {
      options.profile = next;
      i++;
    } else if (arg === '--fallback' && next) {
      options.fallback = next;
      i++;
    } else if (arg === '--server-url' && next) {
      options.serverUrl = next;
      i++;
    } else if (arg === '--timeout' && next) {
      const parsed = Number(next);
      if (Number.isFinite(parsed) && parsed > 0) options.timeoutSeconds = parsed;
      i++;
    } else if (arg === '--min-risk' && next) {
      options.minRisk = next;
      i++;
    }
  }
  return options;
}

function readStdin(maxBytes = MAX_STDIN_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let settled = false;

    const cleanup = () => {
      process.stdin.removeListener('data', onData);
      process.stdin.removeListener('end', onEnd);
      process.stdin.removeListener('error', onError);
    };

    const onData = (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
      totalBytes += buf.length;
      if (totalBytes > maxBytes) {
        settled = true;
        cleanup();
        process.stdin.pause();
        reject(new StdinLimitError(`Antigravity hook stdin exceeded ${maxBytes} byte safety limit (fail-closed).`));
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(Buffer.concat(chunks).toString('utf8'));
    };

    const onError = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(err);
    };

    process.stdin.on('data', onData);
    process.stdin.on('end', onEnd);
    process.stdin.on('error', onError);
    process.stdin.resume();
  });
}

async function main() {
  const options = parseCliArgs(process.argv.slice(2));
  const runtimeSecrets = collectRuntimeSecrets(process.env);
  let rawInput = '';
  try {
    rawInput = await readStdin(MAX_STDIN_BYTES);
  } catch (error) {
    const safeErr = redactString(error instanceof Error ? error.message : String(error), runtimeSecrets);
    const failOutput = options.eventName === 'PostToolUse'
      ? {}
      : options.eventName === 'Stop'
        ? { decision: '' }
        : { decision: 'deny', reason: `Failed reading Antigravity hook stdin (fail-closed): ${safeErr}` };
    process.stdout.write(`${JSON.stringify(failOutput)}\n`);
    process.exitCode = 0;
    return;
  }

  if (rawInput.includes('\0')) {
    const failOutput = options.eventName === 'PostToolUse'
      ? {}
      : options.eventName === 'Stop'
        ? { decision: '' }
        : { decision: 'deny', reason: `Null byte detected on Antigravity PreToolUse stdin (fail-closed). See ${SETUP_URL}.` };
    process.stdout.write(`${JSON.stringify(failOutput)}\n`);
    process.exitCode = 0;
    return;
  }

  let payload;
  try {
    payload = rawInput.trim() ? JSON.parse(rawInput) : {};
  } catch {
    const failOutput = options.eventName === 'PostToolUse'
      ? {}
      : options.eventName === 'Stop'
        ? { decision: '' }
        : {
            decision: 'deny',
            reason: `Malformed JSON received on Antigravity PreToolUse stdin (fail-closed). See ${SETUP_URL}.`,
          };
    process.stdout.write(`${JSON.stringify(failOutput)}\n`);
    process.exitCode = 0;
    return;
  }

  const output = await handleHookEvent(options.eventName, payload, options, process.env);
  process.stdout.write(`${JSON.stringify(output)}\n`);
  process.exitCode = 0;
}

if (require.main === module) {
  main().catch((error) => {
    const runtimeSecrets = collectRuntimeSecrets(process.env);
    const safeErr = redactString(error instanceof Error ? error.message : String(error), runtimeSecrets);
    const out = {
      decision: 'deny',
      reason: `Orbiter Dev hook encountered an unexpected error (fail-closed): ${safeErr}. See ${SETUP_URL}.`,
    };
    process.stdout.write(`${JSON.stringify(out)}\n`);
    process.exitCode = 0;
  });
}

module.exports = {
  MAX_JSON_DEPTH,
  MAX_STDIN_BYTES,
  buildApprovalPayload,
  containsNullByte,
  containsPathTraversal,
  evaluateRisk,
  exceedsMaxDepth,
  handleHookEvent,
  handlePreToolUse,
  isInsideAnyWorkspace,
  isOrbiterSelfTool,
  isSafeReadOnlyCommand,
  mapDecisionToPreToolOutput,
  parseCliArgs,
  parseSseBuffer,
  redactString,
  redactValue,
  resolveApiUrl,
  resolveCredentials,
  shouldRequireApproval,
  validateApiUrl,
};
