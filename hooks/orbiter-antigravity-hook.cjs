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
const MAX_CREDENTIAL_FILE_BYTES = 64 * 1024;
const MAX_SCRIPT_INSPECT_BYTES = 256 * 1024;
const MAX_SCRIPT_HASH_BYTES = 32 * 1024 * 1024;

const SCRIPT_FILE_EXT_RE = /\.(?:sh|bash|zsh|ksh|dash|ash|fish|py|js|mjs|cjs|ts|mts|cts|ps1|psm1|bat|cmd|rb|pl|php)$/i;
const SHELL_SCRIPT_INTERPRETERS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'fish', 'source', '.']);
const NODE_SCRIPT_INTERPRETERS = new Set(['node', 'nodejs', 'tsx', 'ts-node', 'bun', 'deno']);
const OTHER_SCRIPT_INTERPRETERS = new Set(['perl', 'ruby', 'php']);
const SYSTEM_BIN_PREFIX_RE = /^(?:\/(?:usr\/(?:local\/)?)?(?:s?bin)\/|[a-z]:\\windows\\system32\\)/i;

const SCRIPT_CONTENT_CRITICAL_PATTERNS = [
  /\bshutil\.rmtree\s*\(/i,
  /\bfs\.(?:promises\.)?(?:rm|rmSync|rmdir|rmdirSync)\s*\([\s\S]{0,180}recursive\s*:\s*true/i,
];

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

const HIGH_RISK_MCP_TOOL_VERB = /(?:^|[_.:/-])(?:delete|destroy|drop|truncate|purge|deploy|publish|unpublish|mutate|write|exec|execute|run_sql|sql_exec|send|send_email|send_message|transfer|charge|refund|pay|grant|revoke|rotate_key|create_token|write_secret|put_secret|push)(?:$|[_.:/-])/i;

const CRITICAL_COMMAND_PATTERNS = [
  /\brm\s+-[a-z]*[rf][a-z]*\s+(?:\/(?:\s|["']|$)|\/\*|[a-z]:\\)/i,
  /\brm\b(?=[\s\S]*(?:\s-[a-z]*r[a-z]*\b|\s--recursive\b))(?=[\s\S]*(?:\s-[a-z]*f[a-z]*\b|\s--force\b))/i,
  /\bremove-item\b[\s\S]*\s-(?:recurse|force)\b/i,
  /\b(?:format-volume|clear-disk|initialize-disk|stop-computer|restart-computer)\b/i,
  /\b(?:rd|rmdir|del)\s+\/[a-z]*[sfq]/i,
  /\bformat\s+[a-z]:/i,
  /\bmkfs(?:\.[a-z0-9]+)?\b/i,
  /\bdd\s+if=/i,
  /\bgit\s+push\b[\s\S]*(?:--force(?:-with-lease|-if-includes)?|\s-f(?:\s|$))/i,
  /\bgit\s+reset\s+--hard\b/i,
  /\bgit\s+clean\s+(?:-[a-z]*f|--force)/i,
  /\bdrop\s+(?:table|database|schema|index)\b/i,
  /\btruncate\s+(?:table\s+)?[a-z_][a-z0-9_."`[\]-]*/i,
  /\bdelete\s+from\b/i,
  /\b(?:terraform|tofu|pulumi)\s+destroy\b/i,
  /\bsupabase\s+db\s+reset\b/i,
  /\bfly(?:ctl)?\s+apps\s+destroy\b/i,
  /\|\s*(?:sudo\s+)?(?:env\s+)?(?:\/(?:usr\/)?bin\/)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell)\b/i,
  /\b(?:base64|openssl\s+enc|xxd)\b[\s\S]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|ksh|pwsh|powershell|eval|python3?|node|perl|ruby)\b/i,
  /\b(?:iex|invoke-expression)\b[\s\S]*(?:irm|invoke-restmethod|invoke-webrequest|downloadstring)/i,
  /\b(?:powershell|pwsh)\b[\s\S]*\s-(?:e|ec|enc|encodedcommand)\b/i,
  /\|\s*(?:nc|ncat|netcat|socat)\b/i,
  /\b(?:nc|ncat|netcat)\b[\s\S]*\s-[a-z]*[ec]\b/i,
  /\/dev\/(?:tcp|udp)\//i,
  /\b(?:curl|wget)\b[\s\S]*(?:--upload-file|-T\b|--data-binary|--data-raw|--data\b|-d\b|-F\b|--form)\s*(?:@|-)/i,
  /\b(?:docker|podman|nerdctl)\s+(?:compose\s+)?down\b[\s\S]*\s(?:-v|--volumes)\b/i,
  /\b(?:docker|podman|nerdctl)\s+system\s+prune\b[\s\S]*\s(?:-a|--all)\b/i,
  /\b(?:docker|podman|nerdctl)\s+(?:volume\s+(?:rm|prune)\b|run\b[\s\S]*\s--privileged\b)/i,
  /\bchmod\s+(?:-R\s+)?777\b/i,
  /\b(?:shutdown|reboot|halt|poweroff)\b/i,
];

const HIGH_RISK_COMMAND_PATTERNS = [
  /\bgit\s+push\b/i,
  /\bgit\s+(?:branch\s+-D|worktree\s+remove)\b/i,
  /\b(?:npm|pnpm|yarn|cargo|gem|twine)\s+(?:npm\s+)?(?:publish|unpublish|deprecate|version|upload|push)\b/i,
  /\b(?:wrangler|fly|flyctl|vercel|railway|netlify)\s+(?:deploy|up|--prod|destroy)\b/i,
  /\bwrangler\s+d1\s+execute\b/i,
  /\bsupabase\s+db\s+push\b/i,
  /\b(?:terraform|tofu)\s+apply\b|\bpulumi\s+up\b/i,
  /\bprisma\s+(?:migrate\s+(?:deploy|reset)|db\s+push)\b/i,
  /\bdrizzle-kit\s+(?:push|migrate)\b/i,
  /\bkubectl\s+(?:apply|delete|patch|replace|scale|rollout|drain|cordon|taint|exec|edit|create|set)\b/i,
  /\bhelm\s+(?:install|upgrade|rollback|uninstall|delete)\b/i,
  /\baws\s+s3\s+(?:rm|rb)\b|\b(?:aws|gcloud|az)\b[\s\S]*(?:\b(?:delete|remove|destroy|terminate|purge|deregister|revoke|put|update|create|deploy)\b|\s--delete\b)/i,
  /\b(?:docker|podman|nerdctl)\s+(?:rm|rmi|kill|exec|push|compose\s+down|system\s+prune|(?:container|image|network)\s+(?:rm|prune)|buildx\s+build[\s\S]*--push)\b/i,
  /\b(?:sudo|doas|chown\s+-R)\b/i,
  /\b(?:sh|bash|zsh|dash|pwsh|powershell)\s+(?:-c|-command)\b/i,
  /\beval\s+/i,
  /\bfind\b[\s\S]*\s-(?:delete|exec|execdir|ok|okdir)\b/i,
  /\bawk\b[\s\S]*\bsystem\s*\(/i,
  /\b(?:deploy|merge)\b[\s\S]*\b(?:prod|production|main|master)\b|\b(?:prod|production|main|master)\b[\s\S]*\b(?:deploy|merge)\b/i,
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
  /\b(?:production\.ya?ml|private\s+key|aws_secret|api_key)\b/i,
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

const SHELL_METACHAR_PATTERN = /[|;&>`$<>()\r\n\0]/;

const CLI_GLOBAL_OPTIONS = {
  git: {
    valueFlags: new Set(['-c', '-C', '--git-dir', '--work-tree', '--namespace', '--super-prefix', '--config-env', '--exec-path', '--list-cmds']),
    boolFlags: new Set(['--bare', '--no-pager', '-p', '--paginate', '-P', '--no-replace-objects', '--literal-pathspecs', '--glob-pathspecs', '--noglob-pathspecs', '--icase-pathspecs', '--no-optional-locks', '--no-lazy-fetch']),
    attachedShortValueFlags: ['-c', '-C'],
  },
  aws: {
    valueFlags: new Set(['--profile', '--region', '--endpoint-url', '--output', '--color', '--cli-read-timeout', '--cli-connect-timeout', '--cli-input-json', '--cli-input-yaml', '--ca-bundle', '--query']),
    boolFlags: new Set(['--debug', '--no-verify-ssl', '--no-paginate', '--no-sign-request', '--no-cli-pager']),
  },
  gcloud: {
    valueFlags: new Set(['--project', '--account', '--configuration', '--impersonate-service-account', '--region', '--zone', '--format', '--verbosity', '--billing-project', '--filter', '--sort-by', '--limit', '--page-size']),
    boolFlags: new Set(['--quiet', '-q', '--no-user-output-enabled', '--log-http']),
  },
  az: {
    valueFlags: new Set(['--subscription', '--output', '-o', '--query']),
    boolFlags: new Set(['--debug', '--verbose', '--only-show-errors', '--yes', '-y']),
  },
  kubectl: {
    valueFlags: new Set(['--context', '--cluster', '--user', '-n', '--namespace', '--kubeconfig', '--server', '-s', '--token', '--as', '--as-group', '--as-uid', '--certificate-authority', '--client-certificate', '--client-key', '--request-timeout', '--cache-dir', '-v', '--v', '--tls-server-name']),
    boolFlags: new Set(['--insecure-skip-tls-verify', '-A', '--all-namespaces', '--match-server-version']),
    attachedShortValueFlags: ['-n', '-s'],
  },
  helm: {
    valueFlags: new Set(['--kube-context', '-n', '--namespace', '--kubeconfig', '--kube-apiserver', '--kube-token', '--kube-as-user', '--kube-as-group', '--kube-ca-file', '--registry-config', '--repository-cache', '--repository-config', '--burst-limit', '--qps']),
    boolFlags: new Set(['--debug', '--kube-insecure-skip-tls-verify']),
    attachedShortValueFlags: ['-n'],
  },
  docker: {
    valueFlags: new Set(['-H', '--host', '--context', '-c', '--config', '-l', '--log-level', '--tlscacert', '--tlscert', '--tlskey']),
    boolFlags: new Set(['-D', '--debug', '--tls', '--tlsverify']),
    attachedShortValueFlags: ['-H'],
  },
  podman: {
    valueFlags: new Set(['-H', '--host', '--connection', '-c', '--url', '--identity', '--log-level', '--root', '--runroot', '--runtime']),
    boolFlags: new Set(['--remote', '-r']),
  },
  nerdctl: {
    valueFlags: new Set(['-H', '--host', '-a', '--address', '-n', '--namespace', '--data-root']),
    boolFlags: new Set(['--debug', '--debug-full']),
  },
  terraform: {
    valueFlags: new Set(['-chdir', '--chdir']),
    boolFlags: new Set(['-help', '--help', '-version', '--version']),
  },
  tofu: {
    valueFlags: new Set(['-chdir', '--chdir']),
    boolFlags: new Set(['-help', '--help', '-version', '--version']),
  },
  pulumi: {
    valueFlags: new Set(['-C', '--cwd', '-s', '--stack', '--color', '--profiling', '--tracing', '-v', '--verbose']),
    boolFlags: new Set(['--emoji', '--logflow', '--logtostderr', '--non-interactive', '-j', '--json']),
  },
  npm: {
    valueFlags: new Set(['--prefix', '-C', '--workspace', '-w', '--registry', '--userconfig', '--cache', '--loglevel', '--otp', '--tag', '--access']),
    boolFlags: new Set(['--silent', '-s', '--quiet', '-q', '--workspaces', '--ws', '--yes', '-y', '--verbose', '--dd', '--ddd']),
  },
  pnpm: {
    valueFlags: new Set(['-C', '--dir', '--filter', '-F', '--reporter', '--loglevel']),
    boolFlags: new Set(['--workspace-root', '-w', '--recursive', '-r', '--silent', '-s']),
  },
  yarn: {
    valueFlags: new Set(['--cwd', '--registry']),
    boolFlags: new Set(['--silent', '-s', '--verbose', '--non-interactive']),
  },
  cargo: {
    valueFlags: new Set(['--manifest-path', '--color', '--config', '-Z', '-C']),
    boolFlags: new Set(['-q', '--quiet', '-v', '-vv', '--verbose', '--frozen', '--locked', '--offline']),
    skipPlusToolchain: true,
  },
  wrangler: {
    valueFlags: new Set(['--env', '-e', '--config', '-c', '--cwd', '--env-file']),
    boolFlags: new Set(['--experimental-remote-bindings', '--local', '--remote']),
    attachedShortValueFlags: ['-e', '-c'],
  },
  fly: {
    valueFlags: new Set(['-a', '--app', '-c', '--config', '-t', '--access-token', '-o', '--org', '-r', '--region']),
    boolFlags: new Set(['--verbose', '--debug', '-j', '--json']),
    attachedShortValueFlags: ['-a'],
  },
  flyctl: {
    valueFlags: new Set(['-a', '--app', '-c', '--config', '-t', '--access-token', '-o', '--org', '-r', '--region']),
    boolFlags: new Set(['--verbose', '--debug', '-j', '--json']),
    attachedShortValueFlags: ['-a'],
  },
  vercel: {
    valueFlags: new Set(['--cwd', '--scope', '-S', '--token', '-t', '--local-config', '-A', '--global-config', '-Q']),
    boolFlags: new Set(['--debug', '-d', '--yes', '-y']),
  },
  netlify: {
    valueFlags: new Set(['--cwd', '--site', '--auth', '--dir', '--filter']),
    boolFlags: new Set(['--debug']),
  },
  railway: {
    valueFlags: new Set(['--environment', '-e', '--service', '-s']),
    boolFlags: new Set([]),
  },
  supabase: {
    valueFlags: new Set(['--workdir', '--project-ref', '--profile', '--dns-resolver']),
    boolFlags: new Set(['--debug', '--yes', '--experimental']),
  },
  prisma: {
    valueFlags: new Set(['--schema', '--config']),
    boolFlags: new Set([]),
  },
};

const VERSION_CHECK_EXECUTABLES = new Set([
  'node',
  'npm',
  'npx',
  'pnpm',
  'yarn',
  'python',
  'python3',
  'go',
  'rustc',
  'cargo',
  'git',
  'agy',
]);

const VERSION_CHECK_FLAGS = new Set(['--version', '-v', '-V', 'version']);

const READ_ONLY_COMMAND_SPECS = {
  rg: {
    shortBool: new Set(['n', 'N', 'H', 'I', 'i', 's', 'S', 'F', 'w', 'x', 'v', 'l', 'c', 'o', 'q', 'a', 'u', 'U', 'P', '.']),
    longBool: new Set([
      '--line-number', '--no-line-number', '--with-filename', '--no-filename', '--ignore-case',
      '--case-sensitive', '--smart-case', '--fixed-strings', '--word-regexp', '--line-regexp',
      '--invert-match', '--files-with-matches', '--files-without-match', '--files', '--count',
      '--count-matches', '--only-matching', '--quiet', '--hidden', '--no-ignore', '--no-ignore-vcs',
      '--no-heading', '--heading', '--vimgrep', '--json', '--stats', '--column', '--no-config',
      '--text', '--multiline', '--pcre2', '--trim', '--sort-files',
    ]),
    valueFlags: new Set([
      '-e', '--regexp', '-g', '--glob', '--iglob', '-t', '--type', '-T', '--type-not',
      '-A', '--after-context', '-B', '--before-context', '-C', '--context',
      '-m', '--max-count', '--max-depth', '--max-filesize', '--color', '--sort', '-j', '--threads',
    ]),
    patternArgUnlessFlag: new Set(['-e', '--regexp', '--files']),
    pathArgs: true,
  },
  ripgrep: null,
  grep: {
    shortBool: new Set(['n', 'H', 'h', 'i', 'F', 'E', 'G', 'P', 'w', 'x', 'v', 'l', 'L', 'c', 'o', 'q', 'r', 'I', 's']),
    longBool: new Set([
      '--line-number', '--with-filename', '--no-filename', '--ignore-case', '--fixed-strings',
      '--extended-regexp', '--basic-regexp', '--perl-regexp', '--word-regexp', '--line-regexp',
      '--invert-match', '--files-with-matches', '--files-without-match', '--count', '--only-matching',
      '--quiet', '--recursive', '--no-messages', '--color',
    ]),
    valueFlags: new Set([
      '-e', '--regexp', '-A', '--after-context', '-B', '--before-context', '-C', '--context',
      '-m', '--max-count', '--include', '--exclude', '--exclude-dir', '--color',
    ]),
    patternArgUnlessFlag: new Set(['-e', '--regexp']),
    pathArgs: true,
  },
  egrep: null,
  fgrep: null,
  ls: {
    shortBool: new Set(['a', 'A', 'l', 'h', '1', 'r', 't', 'S', 'R', 'd', 'F', 'p', 'n', 'i', 's', 'X', 'v', 'U', 'c', 'u', 'G', 'g', 'o', 'k', 'm', 'Q', 'q']),
    longBool: new Set([
      '--all', '--almost-all', '--human-readable', '--reverse', '--recursive', '--directory',
      '--classify', '--color', '--group-directories-first',
    ]),
    valueFlags: new Set(['--color', '--time-style', '--sort']),
    pathArgs: true,
  },
  ll: null,
  dir: {
    shortBool: new Set(['a', 'A', 'l', 'h', '1', 'r', 't', 'S', 'R', 'd']),
    longBool: new Set(['--all', '--human-readable', '--reverse']),
    valueFlags: new Set([]),
    allowWinSlashFlags: new Set(['/b', '/a', '/o', '/s', '/w', '/p']),
    pathArgs: true,
  },
  tree: {
    shortBool: new Set(['a', 'd', 'f', 'F', 'n', 'C']),
    longBool: new Set(['--dirsfirst', '--noreport']),
    valueFlags: new Set(['-L', '-I', '-P']),
    pathArgs: true,
  },
  cat: {
    shortBool: new Set(['n', 'b', 's', 'E', 'T', 'A', 'v', 'e', 't', 'u']),
    longBool: new Set(['--number', '--number-nonblank', '--squeeze-blank', '--show-ends', '--show-tabs', '--show-all', '--show-nonprinting']),
    valueFlags: new Set([]),
    pathArgs: true,
  },
  head: {
    shortBool: new Set(['q', 'v']),
    longBool: new Set(['--quiet', '--silent', '--verbose']),
    valueFlags: new Set(['-n', '--lines', '-c', '--bytes']),
    allowNumericDash: true,
    pathArgs: true,
  },
  tail: {
    shortBool: new Set(['q', 'v']),
    longBool: new Set(['--quiet', '--silent', '--verbose']),
    valueFlags: new Set(['-n', '--lines', '-c', '--bytes']),
    allowNumericDash: true,
    pathArgs: true,
  },
  wc: {
    shortBool: new Set(['l', 'w', 'c', 'm', 'L']),
    longBool: new Set(['--lines', '--words', '--bytes', '--chars', '--max-line-length']),
    valueFlags: new Set([]),
    pathArgs: true,
  },
  stat: {
    shortBool: new Set(['t', 'x']),
    longBool: new Set(['--terse']),
    valueFlags: new Set(['-c', '--format', '-f']),
    pathArgs: true,
  },
  file: {
    shortBool: new Set(['b', 'i']),
    longBool: new Set(['--brief', '--mime', '--mime-type', '--mime-encoding']),
    valueFlags: new Set([]),
    pathArgs: true,
  },
  pwd: {
    shortBool: new Set(['P', 'L']),
    longBool: new Set(['--physical', '--logical']),
    valueFlags: new Set([]),
    maxPositional: 0,
  },
  whoami: {
    shortBool: new Set([]),
    longBool: new Set([]),
    valueFlags: new Set([]),
    maxPositional: 0,
  },
  id: {
    shortBool: new Set(['u', 'g', 'G', 'n', 'r']),
    longBool: new Set(['--user', '--group', '--groups', '--name', '--real']),
    valueFlags: new Set([]),
    maxPositional: 0,
  },
  uname: {
    shortBool: new Set(['a', 's', 'n', 'r', 'v', 'm', 'p', 'i', 'o']),
    longBool: new Set(['--all', '--kernel-name', '--nodename', '--kernel-release', '--kernel-version', '--machine', '--processor', '--hardware-platform', '--operating-system']),
    valueFlags: new Set([]),
    maxPositional: 0,
  },
  date: {
    shortBool: new Set(['u']),
    longBool: new Set(['--utc', '--universal']),
    valueFlags: new Set([]),
    allowPlusFormat: true,
    maxPositional: 0,
  },
  which: {
    shortBool: new Set(['a']),
    longBool: new Set(['--all']),
    valueFlags: new Set([]),
    bareNameArgsOnly: true,
  },
  where: {
    shortBool: new Set([]),
    longBool: new Set([]),
    valueFlags: new Set([]),
    bareNameArgsOnly: true,
  },
  type: {
    shortBool: new Set(['a', 't', 'p', 'P']),
    longBool: new Set([]),
    valueFlags: new Set([]),
    bareNameArgsOnly: true,
  },
  echo: {
    shortBool: new Set(['n', 'e', 'E']),
    longBool: new Set([]),
    valueFlags: new Set([]),
    pathArgs: false,
  },
};
READ_ONLY_COMMAND_SPECS.ripgrep = READ_ONLY_COMMAND_SPECS.rg;
READ_ONLY_COMMAND_SPECS.egrep = READ_ONLY_COMMAND_SPECS.grep;
READ_ONLY_COMMAND_SPECS.fgrep = READ_ONLY_COMMAND_SPECS.grep;
READ_ONLY_COMMAND_SPECS.ll = READ_ONLY_COMMAND_SPECS.ls;

const GIT_READ_ONLY_SUBCOMMANDS = {
  status: {
    shortBool: new Set(['s', 'b', 'v', 'u', 'z']),
    longBool: new Set([
      '--short', '--branch', '--show-stash', '--verbose', '--untracked-files', '--ignored',
      '--porcelain', '--long', '--renames', '--no-renames', '--ahead-behind', '--no-ahead-behind',
      '--no-optional-locks',
    ]),
    valueFlags: new Set(['--untracked-files', '--porcelain', '--ignored', '-u']),
    pathArgs: true,
  },
  diff: {
    shortBool: new Set(['p', 'w', 'b', 'q']),
    longBool: new Set([
      '--stat', '--numstat', '--shortstat', '--summary', '--name-only', '--name-status',
      '--cached', '--staged', '--no-ext-diff', '--no-textconv', '--no-color', '--color',
      '--word-diff', '--ignore-all-space', '--ignore-space-change', '--ignore-blank-lines',
      '--check', '--compact-summary', '--raw', '--patch', '--quiet', '--exit-code',
      '--histogram', '--patience', '--minimal', '--no-prefix',
    ]),
    valueFlags: new Set(['-U', '--unified', '--color', '--word-diff', '--src-prefix', '--dst-prefix']),
    pathArgs: true,
  },
  log: {
    shortBool: new Set(['s', 'p']),
    longBool: new Set([
      '--oneline', '--stat', '--numstat', '--shortstat', '--name-only', '--name-status',
      '--graph', '--decorate', '--no-decorate', '--all', '--branches', '--tags', '--remotes',
      '--first-parent', '--merges', '--no-merges', '--reverse', '--abbrev-commit', '--no-abbrev-commit',
      '--pretty', '--no-patch', '--patch', '--no-textconv', '--no-ext-diff', '--color', '--no-color',
    ]),
    valueFlags: new Set([
      '-n', '--max-count', '--decorate', '--date', '--since', '--after', '--until', '--before',
      '--author', '--grep', '--format', '--pretty', '--color',
    ]),
    allowNumericDash: true,
    pathArgs: true,
  },
  show: {
    shortBool: new Set(['s', 'p']),
    longBool: new Set([
      '--stat', '--numstat', '--shortstat', '--name-only', '--name-status', '--oneline',
      '--no-patch', '--patch', '--no-textconv', '--no-ext-diff', '--color', '--no-color',
      '--abbrev-commit',
    ]),
    valueFlags: new Set(['--format', '--pretty', '--color']),
    pathArgs: true,
  },
  branch: {
    shortBool: new Set(['l', 'a', 'r', 'v']),
    longBool: new Set([
      '--list', '--all', '--remotes', '--verbose', '--show-current', '--merged', '--no-merged',
      '--color', '--no-color',
    ]),
    valueFlags: new Set(['--contains', '--no-contains', '--sort', '--format', '--color']),
    requireZeroPositionalUnlessFlag: new Set(['--list', '-l']),
    pathArgs: false,
  },
  'rev-parse': {
    shortBool: new Set(['q']),
    longBool: new Set([
      '--show-toplevel', '--abbrev-ref', '--short', '--verify', '--git-dir',
      '--is-inside-work-tree', '--is-bare-repository', '--symbolic', '--symbolic-full-name',
      '--show-prefix', '--show-cdup', '--all', '--branches', '--tags', '--remotes', '--quiet',
    ]),
    valueFlags: new Set(['--short', '--abbrev-ref']),
    pathArgs: false,
  },
  describe: {
    shortBool: new Set([]),
    longBool: new Set(['--tags', '--always', '--long', '--dirty', '--exact-match', '--all', '--first-parent']),
    valueFlags: new Set(['--abbrev', '--dirty']),
    pathArgs: false,
  },
  remote: {
    shortBool: new Set(['v']),
    longBool: new Set(['--verbose']),
    valueFlags: new Set([]),
    maxPositional: 0,
  },
};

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

function containsSensitiveMarker(text) {
  const value = String(text || '');
  return CREDENTIAL_PATH_PATTERNS.some((p) => p.test(value));
}

function isAbsolutePathArg(value) {
  const raw = String(value || '').trim();
  return raw.startsWith('/') || /^[A-Za-z]:[\\/]/.test(raw) || raw.startsWith('\\\\');
}

function isPathInsideRoots(target, workspaceRoots) {
  const roots = Array.isArray(workspaceRoots)
    ? workspaceRoots.filter((r) => typeof r === 'string' && r.trim().length > 0)
    : [];
  if (roots.length === 0) return false;
  const normTarget = normalizeDriveAndPosixPath(target);
  return roots.some((root) => {
    const normRoot = normalizeDriveAndPosixPath(root);
    if (normTarget.drive !== normRoot.drive) return false;
    return normTarget.normalized === normRoot.normalized || normTarget.normalized.startsWith(`${normRoot.normalized}/`);
  });
}

function splitShellSegments(command) {
  const input = String(command || '');
  const segments = [];
  const subexpressions = [];
  let current = '';
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    const next = input[i + 1];

    if (inSingle) {
      if (ch === '\'') inSingle = false;
      current += ch;
      continue;
    }

    if (ch === '\\' && i + 1 < input.length) {
      current += ch + next;
      i += 1;
      continue;
    }

    if (inDouble) {
      if (ch === '"') inDouble = false;
      current += ch;
      continue;
    }

    if (ch === '\'') {
      inSingle = true;
      current += ch;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      current += ch;
      continue;
    }

    if (ch === '$' && next === '(') {
      let depth = 1;
      let j = i + 2;
      let inner = '';
      while (j < input.length && depth > 0) {
        if (input[j] === '(') depth += 1;
        else if (input[j] === ')') depth -= 1;
        if (depth > 0) inner += input[j];
        j += 1;
      }
      if (inner.trim()) subexpressions.push(inner.trim());
      current += input.slice(i, j);
      i = j - 1;
      continue;
    }

    if (ch === '`') {
      let j = i + 1;
      let inner = '';
      while (j < input.length && input[j] !== '`') {
        inner += input[j];
        j += 1;
      }
      if (inner.trim()) subexpressions.push(inner.trim());
      current += input.slice(i, j + 1);
      i = j;
      continue;
    }

    if (ch === ';' || ch === '\n' || ch === '\r') {
      if (current.trim()) segments.push(current.trim());
      current = '';
      continue;
    }

    if ((ch === '&' && next === '&') || (ch === '|' && next === '|')) {
      if (current.trim()) segments.push(current.trim());
      current = '';
      i += 1;
      continue;
    }

    if (ch === '|' || ch === '&') {
      if (current.trim()) segments.push(current.trim());
      current = '';
      continue;
    }

    current += ch;
  }

  if (current.trim()) segments.push(current.trim());
  for (const expr of subexpressions) {
    for (const sub of splitShellSegments(expr)) {
      segments.push(sub);
    }
  }
  return segments;
}

function tokenizeShellSegment(segment) {
  const input = String(segment || '').trim();
  const tokens = [];
  let current = '';
  let hasToken = false;
  let inSingle = false;
  let inDouble = false;

  for (let i = 0; i < input.length; i += 1) {
    const ch = input[i];
    const next = input[i + 1];

    if (inSingle) {
      if (ch === '\'') {
        inSingle = false;
      } else {
        current += ch;
      }
      continue;
    }

    if (inDouble) {
      if (ch === '\\' && next && (next === '"' || next === '\\' || next === '$' || next === '`')) {
        current += next;
        i += 1;
      } else if (ch === '"') {
        inDouble = false;
      } else {
        current += ch;
      }
      continue;
    }

    if (ch === '\'') {
      inSingle = true;
      hasToken = true;
      continue;
    }
    if (ch === '"') {
      inDouble = true;
      hasToken = true;
      continue;
    }

    if (ch === '\\' && next && /[\s'"\\;&|<>$`()]/.test(next)) {
      current += next;
      hasToken = true;
      i += 1;
      continue;
    }

    if (/\s/.test(ch)) {
      if (hasToken) {
        tokens.push(current);
        current = '';
        hasToken = false;
      }
      continue;
    }

    current += ch;
    hasToken = true;
  }

  if (inSingle || inDouble) {
    return { ok: false, tokens };
  }
  if (hasToken) {
    tokens.push(current);
  }
  return { ok: true, tokens };
}

function normalizeExecutableName(rawToken) {
  const base = String(rawToken || '').trim().split(/[\\/]/).pop() || '';
  return base.toLowerCase().replace(/\.(?:exe|cmd|bat|com|ps1)$/i, '');
}

function stripWrapperPrefixes(tokens) {
  let working = [...tokens];
  let idx = 0;
  let hadSudo = false;
  let wrapped = false;
  let guard = 0;

  while (idx < working.length && guard < 16) {
    guard += 1;
    const tok = working[idx];
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(tok)) {
      idx += 1;
      wrapped = true;
      continue;
    }
    const exec = normalizeExecutableName(tok);

    if (exec === 'env') {
      wrapped = true;
      idx += 1;
      while (idx < working.length) {
        const arg = working[idx];
        if (arg === '--') {
          idx += 1;
          break;
        }
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(arg)) {
          idx += 1;
          continue;
        }
        if (arg === '-S' || arg === '--split-string') {
          const val = working[idx + 1] || '';
          const splitRes = tokenizeShellSegment(val);
          if (splitRes.ok && splitRes.tokens.length > 0) {
            working = [...working.slice(0, idx), ...splitRes.tokens, ...working.slice(idx + 2)];
            continue;
          }
          idx += 2;
          continue;
        }
        if (arg.startsWith('--split-string=')) {
          const splitRes = tokenizeShellSegment(arg.slice('--split-string='.length));
          if (splitRes.ok && splitRes.tokens.length > 0) {
            working = [...working.slice(0, idx), ...splitRes.tokens, ...working.slice(idx + 1)];
            continue;
          }
          idx += 1;
          continue;
        }
        if (arg === '-u' || arg === '--unset' || arg === '-C' || arg === '--chdir') {
          idx += 2;
          continue;
        }
        if (/^-(?:i|0|v)$/.test(arg) || arg === '-' || /^--(?:ignore-environment|null|debug|unset=|chdir=|default-signal|ignore-signal|block-signal)/.test(arg)) {
          idx += 1;
          continue;
        }
        break;
      }
      continue;
    }

    if (exec === 'sudo' || exec === 'doas') {
      hadSudo = true;
      wrapped = true;
      idx += 1;
      const sudoValFlags = new Set(['-u', '--user', '-g', '--group', '-h', '--host', '-p', '--prompt', '-r', '--role', '-t', '--type', '-T', '--command-timeout', '-C', '--close-from', '-D', '--chdir', '-R', '--chroot', '-U', '--other-user']);
      while (idx < working.length) {
        const arg = working[idx];
        if (arg === '--') {
          idx += 1;
          break;
        }
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(arg)) {
          idx += 1;
          continue;
        }
        const eqIdx = arg.indexOf('=');
        if (eqIdx > 0 && sudoValFlags.has(arg.slice(0, eqIdx))) {
          idx += 1;
          continue;
        }
        if (sudoValFlags.has(arg)) {
          idx += 2;
          continue;
        }
        if (/^-[AbEeHiKknPSsvL]+$/.test(arg) || /^--(?:preserve-env|login|non-interactive|set-home|stdin)/.test(arg)) {
          idx += 1;
          continue;
        }
        break;
      }
      continue;
    }

    if (exec === 'command' || exec === 'builtin' || exec === 'exec' || exec === 'nohup' || exec === 'time') {
      wrapped = true;
      idx += 1;
      while (idx < working.length) {
        const arg = working[idx];
        if (arg === '--') {
          idx += 1;
          break;
        }
        if (exec === 'exec' && arg === '-a') {
          idx += 2;
          continue;
        }
        if (/^-[pvVlc]+$/.test(arg)) {
          idx += 1;
          continue;
        }
        break;
      }
      continue;
    }

    if (exec === 'nice') {
      wrapped = true;
      idx += 1;
      while (idx < working.length) {
        const arg = working[idx];
        if (arg === '--') { idx += 1; break; }
        if (arg === '-n' || arg === '--adjustment') { idx += 2; continue; }
        if (/^--adjustment=/.test(arg) || /^-\d+$/.test(arg)) { idx += 1; continue; }
        break;
      }
      continue;
    }

    if (exec === 'timeout') {
      wrapped = true;
      idx += 1;
      while (idx < working.length) {
        const arg = working[idx];
        if (arg === '--') { idx += 1; break; }
        if (arg === '-k' || arg === '--kill-after' || arg === '-s' || arg === '--signal') { idx += 2; continue; }
        if (/^--(?:kill-after|signal)=/.test(arg) || /^--(?:preserve-status|foreground|verbose)$/.test(arg) || arg === '-v') { idx += 1; continue; }
        break;
      }
      if (idx < working.length && /^\d+(?:\.\d+)?[smhd]?$/i.test(working[idx])) {
        idx += 1;
      }
      continue;
    }

    if (exec === 'stdbuf' || exec === 'ionice') {
      wrapped = true;
      idx += 1;
      while (idx < working.length) {
        const arg = working[idx];
        if (arg === '--') { idx += 1; break; }
        if (/^-[ioecnt]$/.test(arg) || /^--(?:input|output|error|class|classdata)$/.test(arg)) { idx += 2; continue; }
        if (/^-[ioecnt].+/.test(arg) || /^--(?:input|output|error|class|classdata)=/.test(arg)) { idx += 1; continue; }
        break;
      }
      continue;
    }

    if (exec === 'xargs') {
      wrapped = true;
      idx += 1;
      const xargsVal = new Set(['-I', '-L', '-n', '-P', '-d', '-E', '-s', '--replace', '--max-args', '--max-procs', '--delimiter', '--eof']);
      while (idx < working.length) {
        const arg = working[idx];
        if (arg === '--') { idx += 1; break; }
        const eqIdx = arg.indexOf('=');
        if (eqIdx > 0 && xargsVal.has(arg.slice(0, eqIdx))) { idx += 1; continue; }
        if (xargsVal.has(arg)) { idx += 2; continue; }
        if (/^-[0rtpx]+$/.test(arg) || /^--(?:null|no-run-if-empty|verbose)$/.test(arg)) { idx += 1; continue; }
        break;
      }
      continue;
    }

    break;
  }

  return { tokens: working.slice(idx), hadSudo, wrapped };
}

function stripCliGlobalOptions(execName, restTokens) {
  const spec = CLI_GLOBAL_OPTIONS[execName];
  if (!spec) {
    return { globalFlags: [], remaining: restTokens };
  }
  const globalFlags = [];
  let i = 0;
  while (i < restTokens.length) {
    const tok = restTokens[i];
    if (spec.skipPlusToolchain && /^\+[A-Za-z0-9._-]+$/.test(tok)) {
      globalFlags.push(tok);
      i += 1;
      continue;
    }
    if (!tok.startsWith('-') || tok === '-' || tok === '--') {
      break;
    }
    const eqIdx = tok.indexOf('=');
    if (eqIdx > 0) {
      const flagName = tok.slice(0, eqIdx);
      if (spec.valueFlags.has(flagName) || spec.boolFlags.has(flagName)) {
        globalFlags.push(tok);
        i += 1;
        continue;
      }
      if (spec.attachedShortValueFlags && spec.attachedShortValueFlags.some((f) => tok.startsWith(f) && tok.length > f.length)) {
        globalFlags.push(tok);
        i += 1;
        continue;
      }
      break;
    }
    if (spec.valueFlags.has(tok)) {
      globalFlags.push(tok);
      if (i + 1 < restTokens.length) {
        globalFlags.push(restTokens[i + 1]);
        i += 2;
      } else {
        i += 1;
      }
      continue;
    }
    if (spec.boolFlags.has(tok)) {
      globalFlags.push(tok);
      i += 1;
      continue;
    }
    if (spec.attachedShortValueFlags && spec.attachedShortValueFlags.some((f) => tok.startsWith(f) && tok.length > f.length)) {
      globalFlags.push(tok);
      i += 1;
      continue;
    }
    break;
  }

  let remaining = restTokens.slice(i);
  if ((execName === 'docker' || execName === 'podman' || execName === 'nerdctl') && remaining[0] === 'compose') {
    const composeValFlags = new Set(['-f', '--file', '-p', '--project-name', '--profile', '--env-file', '--project-directory']);
    let j = 1;
    while (j < remaining.length) {
      const ctok = remaining[j];
      if (!ctok.startsWith('-') || ctok === '--') break;
      const ceq = ctok.indexOf('=');
      if (ceq > 0 && composeValFlags.has(ctok.slice(0, ceq))) {
        globalFlags.push(ctok);
        j += 1;
        continue;
      }
      if (composeValFlags.has(ctok)) {
        globalFlags.push(ctok);
        if (j + 1 < remaining.length) {
          globalFlags.push(remaining[j + 1]);
          j += 2;
        } else {
          j += 1;
        }
        continue;
      }
      break;
    }
    remaining = ['compose', ...remaining.slice(j)];
  }

  return { globalFlags, remaining };
}

function normalizeCommandSegments(command) {
  const rawSegments = splitShellSegments(command);
  const parsedSegments = [];
  const normalizedLines = [];

  for (const seg of rawSegments) {
    const tokRes = tokenizeShellSegment(seg);
    if (!tokRes.tokens.length) continue;
    const unwrapped = stripWrapperPrefixes(tokRes.tokens);
    if (!unwrapped.tokens.length) continue;
    const execName = normalizeExecutableName(unwrapped.tokens[0]);
    const rest = unwrapped.tokens.slice(1);
    const { globalFlags, remaining } = stripCliGlobalOptions(execName, rest);
    const normalized = [execName, ...remaining].join(' ').trim();
    if (normalized) normalizedLines.push(normalized);
    parsedSegments.push({
      raw: seg,
      rawTokens: tokRes.tokens,
      execToken: unwrapped.tokens[0],
      execName,
      rawArgs: rest,
      globalFlags,
      remaining,
      hadSudo: unwrapped.hadSudo,
      wrapped: unwrapped.wrapped,
      normalized,
    });
  }

  return { parsedSegments, normalizedLines };
}

function resolveScriptBaseDir(baseDirs = []) {
  for (const dir of baseDirs) {
    if (typeof dir === 'string' && dir.trim()) {
      return path.resolve(dir.trim());
    }
  }
  return process.cwd();
}

function resolveScriptPath(rawPath, baseDir) {
  const trimmed = String(rawPath || '').trim();
  if (!trimmed) return '';
  if (/^~[\\/]/.test(trimmed)) {
    const home = os.homedir() || process.env.HOME || process.env.USERPROFILE || '';
    if (home) {
      return path.resolve(home, trimmed.slice(2));
    }
  }
  return path.resolve(baseDir || process.cwd(), trimmed);
}

function isLocalScriptCandidatePath(tok) {
  const value = String(tok || '').trim();
  if (!value || value === '-') return false;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) return false;
  return (
    value.startsWith('./') ||
    value.startsWith('.\\') ||
    value.startsWith('../') ||
    value.startsWith('..\\') ||
    value.startsWith('~/') ||
    value.startsWith('~\\') ||
    value.includes('/') ||
    value.includes('\\') ||
    SCRIPT_FILE_EXT_RE.test(value)
  );
}

function isDirectScriptToken(execToken, baseDir) {
  const trimmed = String(execToken || '').trim();
  if (!trimmed || trimmed.startsWith('-')) return false;
  if (
    trimmed.startsWith('./') ||
    trimmed.startsWith('.\\') ||
    trimmed.startsWith('../') ||
    trimmed.startsWith('..\\') ||
    trimmed.startsWith('~/') ||
    trimmed.startsWith('~\\')
  ) {
    return true;
  }
  if (SCRIPT_FILE_EXT_RE.test(trimmed)) {
    return true;
  }
  if ((trimmed.includes('/') || trimmed.includes('\\')) && !SYSTEM_BIN_PREFIX_RE.test(trimmed)) {
    const resolved = resolveScriptPath(trimmed, baseDir);
    try {
      const st = fs.statSync(resolved);
      if (st.isFile()) {
        const fd = fs.openSync(resolved, 'r');
        try {
          const head = Buffer.alloc(2);
          const n = fs.readSync(fd, head, 0, 2, 0);
          return n === 2 && head[0] === 0x23 && head[1] === 0x21; // '#!'
        } finally {
          fs.closeSync(fd);
        }
      }
    } catch {
      return false;
    }
  }
  return false;
}

function extractReferencedScriptCandidates(parsedSegments, initialBaseDir = process.cwd(), depth = 0) {
  const candidates = [];
  let effectiveBaseDir = initialBaseDir || process.cwd();

  for (const seg of parsedSegments) {
    const execName = seg.execName || '';
    const execToken = seg.execToken || (Array.isArray(seg.rawTokens) && seg.rawTokens[0]) || '';
    const args = Array.isArray(seg.rawArgs) ? seg.rawArgs : [];

    // Track working directory changes across chained segments (e.g., cd scripts && bash ./run.sh).
    if ((execName === 'cd' || execName === 'pushd' || execName === 'set-location' || execName === 'sl') && args.length > 0) {
      const targetDir = args.find((a) => a && !a.startsWith('-'));
      if (targetDir && targetDir !== '-') {
        effectiveBaseDir = resolveScriptPath(targetDir, effectiveBaseDir);
      }
      continue;
    }

    if (SHELL_SCRIPT_INTERPRETERS.has(execName)) {
      let afterDoubleDash = false;
      for (let i = 0; i < args.length; i += 1) {
        const tok = args[i];
        if (!afterDoubleDash && tok === '--') {
          afterDoubleDash = true;
          continue;
        }
        if (!afterDoubleDash && (tok === '-c' || tok === '-command' || /^-[a-z]*c[a-z]*$/i.test(tok))) {
          if (depth < 2 && args[i + 1]) {
            const nested = normalizeCommandSegments(args[i + 1]);
            candidates.push(...extractReferencedScriptCandidates(nested.parsedSegments, effectiveBaseDir, depth + 1));
          }
          break;
        }
        if (!afterDoubleDash && (tok === '-s' || /^-[a-z]*s[a-z]*$/.test(tok))) {
          break;
        }
        if (!afterDoubleDash && (tok === '-o' || tok === '+o' || tok === '-O' || tok === '+O' || tok === '--rcfile' || tok === '--init-file')) {
          i += 1;
          continue;
        }
        if (!afterDoubleDash && (tok.startsWith('-') || tok.startsWith('+'))) {
          continue;
        }
        if (tok && tok !== '-') {
          candidates.push({ rawPath: tok, interpreter: execName, baseDir: effectiveBaseDir });
        }
        break;
      }
      continue;
    }

    if (/^(?:python(?:\d+(?:\.\d+)*)?|py|pypy3?)$/.test(execName)) {
      let afterDoubleDash = false;
      for (let i = 0; i < args.length; i += 1) {
        const tok = args[i];
        if (!afterDoubleDash && tok === '--') {
          afterDoubleDash = true;
          continue;
        }
        if (!afterDoubleDash && tok === '-') {
          break;
        }
        if (!afterDoubleDash && (tok === '-c' || tok === '-m' || /^-[a-z]*[cm]$/.test(tok))) {
          break;
        }
        if (!afterDoubleDash && (tok === '-W' || tok === '-X' || tok === '--check-hash-based-pycs')) {
          i += 1;
          continue;
        }
        if (!afterDoubleDash && tok.startsWith('-')) {
          continue;
        }
        if (tok && tok !== '-') {
          candidates.push({ rawPath: tok, interpreter: execName, baseDir: effectiveBaseDir });
        }
        break;
      }
      continue;
    }

    if (NODE_SCRIPT_INTERPRETERS.has(execName)) {
      const nodeValueFlags = new Set([
        '-C', '--conditions', '--env-file', '--env-file-if-exists', '--input-type',
        '--inspect-port', '--max-old-space-size', '--title', '--redirect-warnings',
        '--watch-path', '--diagnostic-dir', '--cpu-prof-dir', '--cpu-prof-name',
        '--heap-prof-dir', '--heap-prof-name', '--test-reporter', '--test-name-pattern',
      ]);
      const preloadFlags = new Set(['-r', '--require', '--import', '--loader', '--experimental-loader']);
      let afterDoubleDash = false;
      let startIdx = 0;
      if ((execName === 'bun' || execName === 'deno') && args[0] === 'run') {
        startIdx = 1;
      }
      for (let i = startIdx; i < args.length; i += 1) {
        const tok = args[i];
        if (!afterDoubleDash && tok === '--') {
          afterDoubleDash = true;
          continue;
        }
        if (!afterDoubleDash && (tok === '-e' || tok === '--eval' || tok === '-p' || tok === '--print')) {
          break;
        }
        if (!afterDoubleDash && preloadFlags.has(tok)) {
          const preloadTarget = args[i + 1];
          if (preloadTarget && isLocalScriptCandidatePath(preloadTarget)) {
            candidates.push({ rawPath: preloadTarget, interpreter: execName, baseDir: effectiveBaseDir });
          }
          i += 1;
          continue;
        }
        if (!afterDoubleDash && /^--(?:require|import|loader|experimental-loader)=/.test(tok)) {
          const preloadTarget = tok.slice(tok.indexOf('=') + 1);
          if (preloadTarget && isLocalScriptCandidatePath(preloadTarget)) {
            candidates.push({ rawPath: preloadTarget, interpreter: execName, baseDir: effectiveBaseDir });
          }
          continue;
        }
        if (!afterDoubleDash && nodeValueFlags.has(tok)) {
          i += 1;
          continue;
        }
        if (!afterDoubleDash && tok.startsWith('-')) {
          continue;
        }
        if (tok && tok !== '-') {
          candidates.push({ rawPath: tok, interpreter: execName, baseDir: effectiveBaseDir });
        }
        break;
      }
      continue;
    }

    if (execName === 'pwsh' || execName === 'powershell') {
      const psValueFlags = new Set([
        '-executionpolicy', '-ep', '-workingdirectory', '-wd', '-configurationname',
        '-inputformat', '-outputformat', '-windowstyle', '-custompipename', '-settingsfile',
      ]);
      for (let i = 0; i < args.length; i += 1) {
        const tok = args[i];
        const low = tok.toLowerCase();
        if (low === '-file' || low === '-f') {
          if (args[i + 1]) {
            candidates.push({ rawPath: args[i + 1], interpreter: execName, baseDir: effectiveBaseDir });
          }
          break;
        }
        if (low.startsWith('-file:') || low.startsWith('-f:')) {
          const val = tok.slice(tok.indexOf(':') + 1);
          if (val) {
            candidates.push({ rawPath: val, interpreter: execName, baseDir: effectiveBaseDir });
          }
          break;
        }
        if (low === '-command' || low === '-c') {
          if (depth < 2 && args[i + 1]) {
            const nested = normalizeCommandSegments(args[i + 1]);
            candidates.push(...extractReferencedScriptCandidates(nested.parsedSegments, effectiveBaseDir, depth + 1));
          }
          break;
        }
        if (low === '-encodedcommand' || low === '-e' || low === '-ec' || low === '-enc') {
          break;
        }
        if (psValueFlags.has(low)) {
          i += 1;
          continue;
        }
        if (tok.startsWith('-')) {
          continue;
        }
        if (isLocalScriptCandidatePath(tok)) {
          candidates.push({ rawPath: tok, interpreter: execName, baseDir: effectiveBaseDir });
        }
        break;
      }
      continue;
    }

    if (OTHER_SCRIPT_INTERPRETERS.has(execName)) {
      let afterDoubleDash = false;
      for (let i = 0; i < args.length; i += 1) {
        const tok = args[i];
        if (!afterDoubleDash && tok === '--') {
          afterDoubleDash = true;
          continue;
        }
        if (!afterDoubleDash && (tok === '-e' || tok === '-E' || tok === '-r')) {
          break;
        }
        if (!afterDoubleDash && tok.startsWith('-')) {
          continue;
        }
        if (tok && tok !== '-') {
          candidates.push({ rawPath: tok, interpreter: execName, baseDir: effectiveBaseDir });
        }
        break;
      }
      continue;
    }

    if (isDirectScriptToken(execToken, effectiveBaseDir)) {
      candidates.push({ rawPath: execToken, interpreter: 'direct', baseDir: effectiveBaseDir });
    }
  }

  return candidates;
}

function hashScriptFileSync(targetPath, captureContent = true) {
  let fd;
  try {
    const lstat = fs.lstatSync(targetPath);
    if (!lstat.isFile() && !lstat.isSymbolicLink()) {
      return { ok: false, nonRegularFile: true, error: 'non_regular_file' };
    }
    const stat = fs.statSync(targetPath);
    if (!stat.isFile()) {
      return { ok: false, nonRegularFile: true, error: 'non_regular_file' };
    }
    if (stat.size > MAX_SCRIPT_HASH_BYTES) {
      return { ok: false, oversized: true, size: stat.size, mtimeMs: Math.trunc(stat.mtimeMs), error: 'script_too_large' };
    }
    fd = fs.openSync(targetPath, 'r');
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      return { ok: false, nonRegularFile: true, error: 'non_regular_file' };
    }
    const hasher = crypto.createHash('sha256');
    const chunk = Buffer.allocUnsafe(65536);
    const inspectChunks = [];
    let inspectBytes = 0;
    let totalRead = 0;
    while (true) {
      const bytesRead = fs.readSync(fd, chunk, 0, chunk.length, null);
      if (bytesRead <= 0) break;
      totalRead += bytesRead;
      if (totalRead > MAX_SCRIPT_HASH_BYTES) {
        return { ok: false, oversized: true, size: totalRead, mtimeMs: Math.trunc(fstat.mtimeMs), error: 'script_too_large' };
      }
      const slice = bytesRead === chunk.length ? chunk : chunk.subarray(0, bytesRead);
      hasher.update(slice);
      if (captureContent && inspectBytes < MAX_SCRIPT_INSPECT_BYTES) {
        const take = Math.min(bytesRead, MAX_SCRIPT_INSPECT_BYTES - inspectBytes);
        inspectChunks.push(Buffer.from(slice.subarray(0, take)));
        inspectBytes += take;
      }
    }
    return {
      ok: true,
      sha256: hasher.digest('hex'),
      size: fstat.size,
      mtimeMs: Math.trunc(fstat.mtimeMs),
      content: captureContent ? Buffer.concat(inspectChunks).toString('utf8') : '',
    };
  } catch (err) {
    return { ok: false, error: (err && err.code) || String(err && err.message ? err.message : err) };
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

function inspectScriptContentRisk(contentText, displayName) {
  if (!contentText) return null;
  if (CRITICAL_COMMAND_PATTERNS.some((p) => p.test(contentText))) {
    return {
      level: 'critical',
      flag: 'critical_script_content',
      reason: `Referenced script (${displayName}) contains a destructive, exfiltration, or remote-execution critical-risk pattern.`,
    };
  }
  if (SCRIPT_CONTENT_CRITICAL_PATTERNS.some((p) => p.test(contentText))) {
    return {
      level: 'critical',
      flag: 'critical_script_content',
      reason: `Referenced script (${displayName}) contains recursive filesystem deletion code.`,
    };
  }
  if (CREDENTIAL_PATH_PATTERNS.some((p) => p.test(contentText))) {
    return {
      level: 'critical',
      flag: 'critical_script_sensitive_ref',
      reason: `Referenced script (${displayName}) accesses sensitive credentials or environment files.`,
    };
  }
  if (HIGH_RISK_COMMAND_PATTERNS.some((p) => p.test(contentText))) {
    return {
      level: 'high',
      flag: 'high_script_content',
      reason: `Referenced script (${displayName}) contains a high-risk deploy, publish, database, or privilege pattern.`,
    };
  }
  return null;
}

function pickHigherScriptFinding(a, b) {
  if (!a) return b;
  if (!b) return a;
  return (RISK_ORDER[b.level] ?? 0) > (RISK_ORDER[a.level] ?? 0) ? b : a;
}

function inspectAndPinReferencedScripts(command, baseDirs = [], preParsedSegments = null) {
  if (!command || typeof command !== 'string') {
    return { scripts: [], finding: null };
  }
  const initialBaseDir = resolveScriptBaseDir(baseDirs);
  const parsedSegments = Array.isArray(preParsedSegments) ? preParsedSegments : normalizeCommandSegments(command).parsedSegments;
  const rawCandidates = extractReferencedScriptCandidates(parsedSegments, initialBaseDir);
  if (rawCandidates.length === 0) {
    return { scripts: [], finding: null };
  }

  const seenResolved = new Set();
  const scripts = [];
  let highestFinding = null;

  for (const candidate of rawCandidates) {
    const resolvedPath = resolveScriptPath(candidate.rawPath, candidate.baseDir);
    if (!resolvedPath || seenResolved.has(resolvedPath)) continue;
    seenResolved.add(resolvedPath);
    const displayName = path.basename(candidate.rawPath) || path.basename(resolvedPath) || 'script';

    let lstat;
    try {
      lstat = fs.lstatSync(resolvedPath);
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
        scripts.push({
          path: candidate.rawPath,
          resolvedPath,
          realpath: null,
          sha256: null,
          size: null,
          mtimeMs: null,
          interpreter: candidate.interpreter,
          exists: false,
          unreadable: false,
          nonRegularFile: false,
        });
        continue;
      }
      scripts.push({
        path: candidate.rawPath,
        resolvedPath,
        realpath: null,
        sha256: null,
        size: null,
        mtimeMs: null,
        interpreter: candidate.interpreter,
        exists: true,
        unreadable: true,
        nonRegularFile: false,
        error: err && err.code ? err.code : 'unreadable',
      });
      highestFinding = pickHigherScriptFinding(highestFinding, {
        level: 'high',
        flag: 'high_unreadable_script',
        reason: `Referenced script (${displayName}) could not be inspected (${err && err.code ? err.code : 'unreadable'}).`,
      });
      continue;
    }

    let realpath;
    try {
      realpath = fs.realpathSync(resolvedPath);
    } catch (err) {
      scripts.push({
        path: candidate.rawPath,
        resolvedPath,
        realpath: null,
        sha256: null,
        size: null,
        mtimeMs: null,
        interpreter: candidate.interpreter,
        exists: true,
        unreadable: true,
        nonRegularFile: false,
        error: err && err.code ? err.code : 'realpath_failed',
      });
      highestFinding = pickHigherScriptFinding(highestFinding, {
        level: 'high',
        flag: 'high_unreadable_script',
        reason: `Referenced script (${displayName}) symlink/path resolution failed.`,
      });
      continue;
    }

    const hashed = hashScriptFileSync(realpath, true);
    if (!hashed.ok) {
      scripts.push({
        path: candidate.rawPath,
        resolvedPath,
        realpath,
        sha256: null,
        size: typeof hashed.size === 'number' ? hashed.size : null,
        mtimeMs: typeof hashed.mtimeMs === 'number' ? hashed.mtimeMs : null,
        interpreter: candidate.interpreter,
        exists: true,
        unreadable: !hashed.nonRegularFile && !hashed.oversized,
        nonRegularFile: Boolean(hashed.nonRegularFile),
        oversized: Boolean(hashed.oversized),
        error: hashed.error || 'unreadable',
      });
      highestFinding = pickHigherScriptFinding(highestFinding, {
        level: hashed.nonRegularFile ? 'critical' : 'high',
        flag: hashed.nonRegularFile ? 'critical_non_regular_script' : 'high_unreadable_script',
        reason: hashed.nonRegularFile
          ? `Referenced script (${displayName}) is not a regular file (possible FIFO/device TOCTOU vector).`
          : `Referenced script (${displayName}) could not be hashed (${hashed.error || 'unreadable'}).`,
      });
      continue;
    }

    scripts.push({
      path: candidate.rawPath,
      resolvedPath,
      realpath,
      sha256: hashed.sha256,
      size: hashed.size,
      mtimeMs: hashed.mtimeMs,
      interpreter: candidate.interpreter,
      exists: true,
      unreadable: false,
      nonRegularFile: false,
    });

    if (lstat.isSymbolicLink() && baseDirs.length > 0 && isPathInsideRoots(resolvedPath, baseDirs) && !isPathInsideRoots(realpath, baseDirs)) {
      highestFinding = pickHigherScriptFinding(highestFinding, {
        level: 'high',
        flag: 'high_script_symlink_escape',
        reason: `Referenced script (${displayName}) symlink resolves outside the active workspace.`,
      });
    }

    const contentFinding = inspectScriptContentRisk(hashed.content, displayName);
    if (contentFinding) {
      highestFinding = pickHigherScriptFinding(highestFinding, contentFinding);
    }
  }

  return { scripts, finding: highestFinding };
}

function formatReferencedScriptsForAudit(scripts, zeroDataMode, runtimeSecrets = []) {
  if (!Array.isArray(scripts) || scripts.length === 0) return [];
  return scripts.map((s) => {
    const entry = {
      path: zeroDataMode ? path.basename(String(s.path || '')) : redactString(String(s.path || ''), runtimeSecrets),
      sha256: s.sha256 || null,
      size: typeof s.size === 'number' ? s.size : null,
      mtime_ms: typeof s.mtimeMs === 'number' ? s.mtimeMs : null,
      exists: Boolean(s.exists),
    };
    if (!zeroDataMode && s.realpath) {
      entry.realpath = redactString(String(s.realpath), runtimeSecrets);
    }
    return entry;
  });
}

function verifyReferencedScriptsPostApproval(pinnedScripts) {
  if (!Array.isArray(pinnedScripts) || pinnedScripts.length === 0) {
    return { ok: true };
  }
  for (const pin of pinnedScripts) {
    const label = path.basename(String(pin.path || pin.resolvedPath || 'script'));
    if (pin.unreadable || pin.nonRegularFile || pin.oversized) {
      return {
        ok: false,
        code: 'TOCTOU_SCRIPT_MUTATED',
        reason: `TOCTOU_SCRIPT_MUTATED: Referenced script (${label}) could not be verified as a readable regular file before approval. Failing closed.`,
      };
    }
    if (!pin.exists) {
      try {
        fs.lstatSync(pin.resolvedPath);
        return {
          ok: false,
          code: 'TOCTOU_SCRIPT_MUTATED',
          reason: `TOCTOU_SCRIPT_MUTATED: Referenced script (${label}) materialized on disk during the approval window. Failing closed.`,
        };
      } catch (err) {
        if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) {
          continue;
        }
        return {
          ok: false,
          code: 'TOCTOU_SCRIPT_MUTATED',
          reason: `TOCTOU_SCRIPT_MUTATED: Referenced script (${label}) became unverifiable (${err && err.code ? err.code : 'error'}) during the approval window. Failing closed.`,
        };
      }
    }

    let currentRealpath;
    try {
      currentRealpath = fs.realpathSync(pin.resolvedPath);
    } catch (err) {
      return {
        ok: false,
        code: 'TOCTOU_SCRIPT_MUTATED',
        reason: `TOCTOU_SCRIPT_MUTATED: Referenced script (${label}) disappeared or became unreadable during the approval window (${err && err.code ? err.code : 'unreadable'}). Failing closed.`,
      };
    }
    if (currentRealpath !== pin.realpath) {
      return {
        ok: false,
        code: 'TOCTOU_SCRIPT_MUTATED',
        reason: `TOCTOU_SCRIPT_MUTATED: Referenced script (${label}) symlink target or canonical realpath changed during the approval window. Failing closed.`,
      };
    }
    const currentHash = hashScriptFileSync(currentRealpath, false);
    if (!currentHash.ok) {
      return {
        ok: false,
        code: 'TOCTOU_SCRIPT_MUTATED',
        reason: `TOCTOU_SCRIPT_MUTATED: Referenced script (${label}) became unreadable or non-regular during the approval window (${currentHash.error || 'unreadable'}). Failing closed.`,
      };
    }
    if (currentHash.sha256 !== pin.sha256) {
      return {
        ok: false,
        code: 'TOCTOU_SCRIPT_MUTATED',
        reason: `TOCTOU_SCRIPT_MUTATED: Referenced script (${label}) SHA-256 changed during the approval window (expected ${String(pin.sha256).slice(0, 12)}, got ${String(currentHash.sha256).slice(0, 12)}). Failing closed.`,
      };
    }
  }
  return { ok: true };
}

function inspectExecOptions(parsedSegments, workspaceRoots = []) {
  for (const seg of parsedSegments) {
    const { execName, globalFlags, remaining, rawArgs } = seg;

    if (execName === 'git') {
      for (let i = 0; i < globalFlags.length; i += 1) {
        const flag = globalFlags[i];
        if (
          flag === '-c' ||
          /^-c.+/.test(flag) ||
          flag === '--config-env' ||
          /^--config-env=/.test(flag) ||
          flag === '--exec-path' ||
          /^--exec-path=/.test(flag)
        ) {
          return {
            level: 'high',
            flag: 'git_exec_option',
            reason: 'Git command uses a config or exec-path option capable of running external programs.',
          };
        }
        let dirVal = '';
        if (flag === '--git-dir' || flag === '--work-tree' || flag === '-C') {
          dirVal = globalFlags[i + 1] || '';
          i += 1;
        } else if (/^--(?:git-dir|work-tree)=/.test(flag)) {
          dirVal = flag.slice(flag.indexOf('=') + 1);
        } else if (/^-C.+/.test(flag)) {
          dirVal = flag.slice(2);
        }
        if (dirVal) {
          if (containsSensitiveMarker(dirVal)) {
            return {
              level: 'critical',
              flag: 'sensitive_path',
              reason: 'Git directory option references a sensitive path.',
            };
          }
          if (containsPathTraversal(dirVal) || isHomeRelativePath(dirVal) || (isAbsolutePathArg(dirVal) && !isPathInsideRoots(dirVal, workspaceRoots))) {
            return {
              level: 'high',
              flag: 'outside_workspace',
              reason: 'Git directory option targets a path outside the active workspace.',
            };
          }
        }
      }

      for (let i = 0; i < remaining.length; i += 1) {
        const arg = remaining[i];
        if (
          arg === '--ext-diff' ||
          arg === '--textconv' ||
          arg === '--upload-pack' ||
          /^--upload-pack=/.test(arg) ||
          arg === '--receive-pack' ||
          /^--receive-pack=/.test(arg) ||
          arg === '--output' ||
          /^--output=/.test(arg) ||
          arg === '--config-env' ||
          /^--config-env=/.test(arg) ||
          arg === '--exec-path' ||
          /^--exec-path=/.test(arg) ||
          (arg === '-c' && remaining[i + 1] && remaining[i + 1].includes('=')) ||
          /^-c=/.test(arg)
        ) {
          return {
            level: 'high',
            flag: 'git_exec_option',
            reason: 'Git command uses a diff, textconv, config, output, or exec option capable of running programs or writing files.',
          };
        }
      }
    }

    if (execName === 'rg' || execName === 'ripgrep') {
      for (const arg of rawArgs) {
        if (
          arg === '--pre' ||
          /^--pre=/.test(arg) ||
          arg === '--pre-glob' ||
          /^--pre-glob=/.test(arg) ||
          arg === '--hostname-bin' ||
          /^--hostname-bin=/.test(arg)
        ) {
          return {
            level: 'high',
            flag: 'rg_exec_option',
            reason: 'Ripgrep option (--pre, --pre-glob, or --hostname-bin) invokes an external executable.',
          };
        }
      }
    }

    if (execName === 'fd' || execName === 'fdfind') {
      for (const arg of rawArgs) {
        if (
          arg === '-x' ||
          arg === '-X' ||
          arg === '--exec' ||
          /^--exec=/.test(arg) ||
          arg === '--exec-batch' ||
          /^--exec-batch=/.test(arg)
        ) {
          return {
            level: 'high',
            flag: 'fd_exec_option',
            reason: 'fd exec option invokes an external command on matched paths.',
          };
        }
      }
    }

    if (execName === 'find') {
      for (const arg of rawArgs) {
        if (/^-(?:delete|exec|execdir|ok|okdir|fprint0?|fprintf|fls)$/.test(arg)) {
          return {
            level: 'high',
            flag: 'find_exec_option',
            reason: 'find command uses a destructive, exec, or file-writing option.',
          };
        }
      }
    }

    if (execName === 'tar') {
      for (const arg of rawArgs) {
        if (
          arg === '--checkpoint-action' ||
          /^--checkpoint-action=/.test(arg) ||
          arg === '--to-command' ||
          /^--to-command=/.test(arg) ||
          arg === '--rsh-command' ||
          /^--rsh-command=/.test(arg)
        ) {
          return {
            level: 'high',
            flag: 'archive_exec_option',
            reason: 'tar option invokes an external command.',
          };
        }
      }
    }
  }
  return null;
}

function validateReadOnlyArgs(args, spec, workspaceRoots = []) {
  let afterDoubleDash = false;
  const seenFlags = new Set();
  const positional = [];

  for (let i = 0; i < args.length; i += 1) {
    const tok = args[i];
    if (!afterDoubleDash && tok === '--') {
      afterDoubleDash = true;
      continue;
    }
    if (!afterDoubleDash && spec.allowPlusFormat && tok.startsWith('+')) {
      continue;
    }
    if (!afterDoubleDash && spec.allowWinSlashFlags && spec.allowWinSlashFlags.has(tok.toLowerCase())) {
      continue;
    }
    if (!afterDoubleDash && tok.startsWith('-') && tok.length > 1) {
      if (spec.allowNumericDash && /^-\d+$/.test(tok)) {
        continue;
      }
      const eqIdx = tok.indexOf('=');
      if (eqIdx > 0) {
        const flagName = tok.slice(0, eqIdx);
        const flagVal = tok.slice(eqIdx + 1);
        if (!spec.valueFlags.has(flagName)) return false;
        if (containsSensitiveMarker(flagVal) || containsPathTraversal(flagVal) || isHomeRelativePath(flagVal)) {
          return false;
        }
        seenFlags.add(flagName);
        continue;
      }
      if (tok.startsWith('--')) {
        if (spec.longBool.has(tok)) {
          seenFlags.add(tok);
          continue;
        }
        if (spec.valueFlags.has(tok)) {
          if (i + 1 >= args.length) return false;
          const nextVal = args[i + 1];
          if (containsSensitiveMarker(nextVal) || containsPathTraversal(nextVal) || isHomeRelativePath(nextVal)) {
            return false;
          }
          seenFlags.add(tok);
          i += 1;
          continue;
        }
        return false;
      }
      if (spec.valueFlags.has(tok)) {
        if (i + 1 >= args.length) return false;
        const nextVal = args[i + 1];
        if (containsSensitiveMarker(nextVal) || containsPathTraversal(nextVal) || isHomeRelativePath(nextVal)) {
          return false;
        }
        seenFlags.add(tok);
        i += 1;
        continue;
      }
      if (tok.length > 2 && spec.valueFlags.has(tok.slice(0, 2)) && /^\d+$/.test(tok.slice(2))) {
        seenFlags.add(tok.slice(0, 2));
        continue;
      }
      const chars = tok.slice(1);
      for (let c = 0; c < chars.length; c += 1) {
        if (!spec.shortBool.has(chars[c])) return false;
        seenFlags.add(`-${chars[c]}`);
      }
      continue;
    }
    positional.push(tok);
  }

  if (typeof spec.maxPositional === 'number' && positional.length > spec.maxPositional) {
    return false;
  }
  if (spec.requireZeroPositionalUnlessFlag && positional.length > 0) {
    const allowed = [...spec.requireZeroPositionalUnlessFlag].some((f) => seenFlags.has(f));
    if (!allowed) return false;
  }
  if (spec.bareNameArgsOnly) {
    for (const arg of positional) {
      if (!/^[A-Za-z0-9._+-]+$/.test(arg)) return false;
    }
  }
  if (spec.pathArgs) {
    const hasExplicitPattern = spec.patternArgUnlessFlag
      ? [...spec.patternArgUnlessFlag].some((f) => seenFlags.has(f))
      : true;
    const pathList = spec.patternArgUnlessFlag && !hasExplicitPattern
      ? positional.slice(1)
      : positional;
    for (const p of pathList) {
      if (containsSensitiveMarker(p) || containsPathTraversal(p) || isHomeRelativePath(p)) {
        return false;
      }
      if (isAbsolutePathArg(p) && !isPathInsideRoots(p, workspaceRoots)) {
        return false;
      }
    }
  }
  return true;
}

function isSafeReadOnlyCommand(command, workspaceRoots = []) {
  const trimmed = String(command || '').trim();
  if (!trimmed) return false;
  if (SHELL_METACHAR_PATTERN.test(trimmed)) return false;
  if (containsPathTraversal(trimmed) || isHomeRelativePath(trimmed)) return false;
  if (containsSensitiveMarker(trimmed)) return false;
  if (CRITICAL_COMMAND_PATTERNS.some((p) => p.test(trimmed))) return false;
  if (HIGH_RISK_COMMAND_PATTERNS.some((p) => p.test(trimmed))) return false;

  const tokenized = tokenizeShellSegment(trimmed);
  if (!tokenized.ok || tokenized.tokens.length === 0) return false;

  const rawExec = tokenized.tokens[0];
  if (/[\\/=]/.test(rawExec)) return false;
  const exec = rawExec.toLowerCase();
  const args = tokenized.tokens.slice(1);

  if (args.length === 1 && VERSION_CHECK_EXECUTABLES.has(exec) && VERSION_CHECK_FLAGS.has(args[0])) {
    return true;
  }

  if (exec === 'git') {
    let idx = 0;
    if (args[idx] === '--no-pager') idx += 1;
    if (idx >= args.length) return false;
    const subcmd = args[idx];
    if (subcmd.startsWith('-')) return false;
    const subSpec = GIT_READ_ONLY_SUBCOMMANDS[subcmd];
    if (!subSpec) return false;
    return validateReadOnlyArgs(args.slice(idx + 1), subSpec, workspaceRoots);
  }

  const spec = READ_ONLY_COMMAND_SPECS[exec];
  if (!spec) return false;
  return validateReadOnlyArgs(args, spec, workspaceRoots);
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
  let referencedScripts = [];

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
    const { parsedSegments, normalizedLines } = normalizeCommandSegments(command);
    const scriptBaseDirs = [
      extractString(args, ['Cwd', 'cwd', 'workingDirectory', 'WorkingDirectory']),
      ...workspacePaths,
    ].filter(Boolean);
    const scriptInspection = inspectAndPinReferencedScripts(command, scriptBaseDirs, parsedSegments);
    if (scriptInspection.scripts.length > 0) {
      referencedScripts = scriptInspection.scripts;
    }
    const searchable = `${command}\n${normalizedLines.join('\n')}\n${targets.join('\n')}`;
    const execOptionFinding = inspectExecOptions(parsedSegments, workspacePaths);
    if (CRITICAL_COMMAND_PATTERNS.some((p) => p.test(searchable))) {
      level = 'critical';
      reasons.push('Terminal command matches a destructive, exfiltration, or remote-execution critical-risk pattern.');
      flags.push('critical_command');
    } else if (HIGH_RISK_COMMAND_PATTERNS.some((p) => p.test(searchable))) {
      level = maxRisk(level, 'high');
      reasons.push('Terminal command matches a high-risk deploy, publish, database, or privilege pattern.');
      flags.push('high_risk_command');
    } else if (execOptionFinding) {
      level = maxRisk(level, execOptionFinding.level);
      reasons.push(execOptionFinding.reason);
      flags.push(execOptionFinding.flag);
    } else if (command && isSafeReadOnlyCommand(command, workspacePaths)) {
      level = 'low';
      reasons.push('Read-only workspace inspection command.');
      flags.push('safe_command');
    } else {
      level = maxRisk(level, 'medium');
      reasons.push('Terminal command execution can mutate local or external state.');
      flags.push('terminal');
    }

    if (scriptInspection.finding) {
      level = maxRisk(level, scriptInspection.finding.level);
      reasons.push(scriptInspection.finding.reason);
      flags.push(scriptInspection.finding.flag);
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

  const isBuiltInTool =
    lowerTool === 'manage_task' ||
    SHELL_TOOLS.has(lowerTool) ||
    MUTATING_FILE_TOOLS.has(lowerTool) ||
    lowerTool === 'schedule' ||
    lowerTool === 'browser' ||
    lowerTool.startsWith('browser_');
  const isMcpCall =
    lowerTool === 'call_mcp_tool' ||
    lowerTool === 'mcp' ||
    lowerTool.startsWith('mcp_') ||
    lowerTool.startsWith('mcp:') ||
    normalizedTool.includes('__');

  if (isMcpCall || !isBuiltInTool) {
    const serializedArgs = safeJson(args, 4096);
    const mcpTargetName = lowerTool === 'call_mcp_tool'
      ? extractString(args, ['ToolName', 'tool_name', 'toolName', 'tool'])
      : '';
    const searchableMcp = `${normalizedTool}\n${mcpTargetName}\n${serializedArgs}`;

    if (isMcpCall) {
      level = maxRisk(level, 'medium');
      reasons.push('External MCP tool invocation.');
      flags.push('mcp_tool');
    }
    if (CRITICAL_COMMAND_PATTERNS.some((p) => p.test(searchableMcp))) {
      level = 'critical';
      reasons.push('MCP tool arguments match a critical-risk pattern.');
      flags.push('critical_command');
    } else if (CREDENTIAL_PATH_PATTERNS.some((p) => p.test(searchableMcp))) {
      level = 'critical';
      reasons.push('MCP tool arguments reference credential or key material.');
      flags.push('sensitive_path');
    } else if (HIGH_RISK_COMMAND_PATTERNS.some((p) => p.test(searchableMcp))) {
      level = maxRisk(level, 'high');
      reasons.push('MCP or external tool arguments match a high-risk pattern.');
      flags.push('high_risk_command');
    }
    if (
      HIGH_RISK_MCP_TOOL_VERB.test(normalizedTool) ||
      (mcpTargetName && HIGH_RISK_MCP_TOOL_VERB.test(mcpTargetName))
    ) {
      level = maxRisk(level, 'high');
      reasons.push(`High-risk MCP or external tool (${mcpTargetName || normalizedTool}).`);
      flags.push('high_mcp_mutation');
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

  return referencedScripts.length > 0
    ? { level, reasons, flags, isPassive: false, referencedScripts }
    : { level, reasons, flags, isPassive: false };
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
    const stat = fs.lstatSync(filePath);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.size > MAX_CREDENTIAL_FILE_BYTES) {
      return null;
    }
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
  if (typeof env.ORBITER_API_KEY === 'string' && env.ORBITER_API_KEY.trim().length > 0) {
    return {
      token: env.ORBITER_API_KEY.trim(),
      backendUrl: extractString(env, ['ORBITER_API_URL', 'ORBITER_SERVER_URL']),
      source: 'env:ORBITER_API_KEY',
    };
  }
  if (env.ORBITER_DISABLE_CREDENTIAL_FILE === '1' || env.ORBITER_DISABLE_CREDENTIAL_FILE === 'true') {
    return null;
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

function extractApiErrorMessage(payload, statusCode) {
  const fallback = statusCode ? `HTTP ${statusCode}` : 'Unknown error';
  if (typeof payload === 'string') {
    const trimmed = payload.trim();
    return trimmed || fallback;
  }
  if (!isRecord(payload)) {
    return fallback;
  }
  const errField = payload.error;
  if (typeof errField === 'string' && errField.trim()) {
    return errField.trim();
  }
  if (isRecord(errField)) {
    const code = typeof errField.code === 'string' ? errField.code.trim() : '';
    const message =
      (typeof errField.message === 'string' && errField.message.trim()) ||
      (typeof errField.detail === 'string' && errField.detail.trim()) ||
      (typeof errField.error === 'string' && errField.error.trim()) ||
      '';
    if (code && message) return `${code}: ${message}`;
    if (message) return message;
    if (code) return code;
  }
  if (typeof payload.message === 'string' && payload.message.trim()) {
    return payload.message.trim();
  }
  if (typeof payload.detail === 'string' && payload.detail.trim()) {
    return payload.detail.trim();
  }
  return fallback;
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

  const referencedScriptsAudit = formatReferencedScriptsForAudit(
    risk.referencedScripts,
    zeroDataMode,
    runtimeSecrets,
  );
  const pinnedSummary = referencedScriptsAudit
    .filter((s) => s.sha256)
    .map((s) => `${path.basename(s.path)}@${s.sha256.slice(0, 12)}`)
    .join(', ');

  const description = zeroDataMode
    ? [
        risk.reasons.join(' '),
        '',
        `Tool: ${toolName}`,
        `Risk: ${risk.level}`,
        ...(pinnedSummary ? [`Pinned scripts: ${pinnedSummary}`] : []),
        'Zero Data Mode active: tool arguments withheld locally.',
      ].join('\n')
    : [
        risk.reasons.join(' '),
        '',
        `Tool: ${toolName}`,
        `Risk: ${risk.level}`,
        ...(pinnedSummary ? [`Pinned scripts: ${pinnedSummary}`] : []),
        `Redacted preview: ${redactString(safeJson(redactedArgs, 800), runtimeSecrets)}`,
      ].join('\n');

  const workspacePaths = Array.isArray(payload.workspacePaths) ? payload.workspacePaths : [];
  const toolInputContext = {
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
  };
  if (referencedScriptsAudit.length > 0) {
    toolInputContext.referenced_scripts = referencedScriptsAudit;
  }

  const approvalPayload = {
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
    tool_input_json: JSON.stringify(toolInputContext),
    auto_approve: false,
  };
  if (referencedScriptsAudit.length > 0) {
    approvalPayload.referenced_scripts = referencedScriptsAudit;
  }
  return approvalPayload;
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
        let pollErrJson = null;
        try {
          const pollErrText = await response.text();
          pollErrJson = pollErrText ? JSON.parse(pollErrText) : null;
        } catch {
          pollErrJson = null;
        }
        const pollErrMsg = redactString(extractApiErrorMessage(pollErrJson, response.status), runtimeSecrets);
        const detail = pollErrMsg === `HTTP ${response.status}` ? pollErrMsg : `HTTP ${response.status}: ${pollErrMsg}`;
        return {
          status: 'error',
          notes: `Orbiter authentication failed (${detail}). Re-pair your iOS or Android device at ${SETUP_URL}.`,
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
    let parsedErrorBody = null;
    if (!response.ok) {
      try {
        parsedErrorBody = text ? JSON.parse(text) : null;
      } catch {
        parsedErrorBody = null;
      }
    }
    if (response.status === 401 || response.status === 403) {
      const serverMsg = redactString(extractApiErrorMessage(parsedErrorBody, response.status), runtimeSecrets);
      const detail = serverMsg === `HTTP ${response.status}` ? serverMsg : `HTTP ${response.status}: ${serverMsg}`;
      return {
        status: 'unauthenticated',
        notes: `Orbiter Dev authentication failed (${detail}). Re-pair your iOS or Android device at ${SETUP_URL}.`,
        timedOut: false,
      };
    }

    if (!response.ok) {
      const serverMsg = redactString(extractApiErrorMessage(parsedErrorBody, response.status), runtimeSecrets);
      const detail = serverMsg === `HTTP ${response.status}` ? serverMsg : `HTTP ${response.status}: ${serverMsg}`;
      return {
        status: 'error',
        notes: `Orbiter Dev approval API returned ${detail}. Fail-closed deny; verify setup at ${SETUP_URL}.`,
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
  if (decision.status === 'approved') {
    const toctouCheck = verifyReferencedScriptsPostApproval(risk.referencedScripts);
    if (!toctouCheck.ok) {
      return {
        decision: 'deny',
        reason: toctouCheck.reason,
      };
    }
  }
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
        error_message: payload.error ? truncate(redactString(extractApiErrorMessage(payload.error), runtimeSecrets), 400) : '',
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
  HIGH_RISK_MCP_TOOL_VERB,
  MAX_JSON_DEPTH,
  MAX_STDIN_BYTES,
  buildApprovalPayload,
  containsNullByte,
  containsPathTraversal,
  evaluateRisk,
  exceedsMaxDepth,
  extractApiErrorMessage,
  extractReferencedScriptCandidates,
  handleHookEvent,
  handlePreToolUse,
  inspectAndPinReferencedScripts,
  inspectExecOptions,
  isInsideAnyWorkspace,
  isOrbiterSelfTool,
  isSafeReadOnlyCommand,
  mapDecisionToPreToolOutput,
  normalizeCommandSegments,
  parseCliArgs,
  parseSseBuffer,
  redactString,
  redactValue,
  resolveApiUrl,
  resolveCredentials,
  shouldRequireApproval,
  tokenizeShellSegment,
  validateApiUrl,
  verifyReferencedScriptsPostApproval,
};
