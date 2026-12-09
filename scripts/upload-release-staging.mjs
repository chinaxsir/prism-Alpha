#!/usr/bin/env node
/**
 * Prism CI 自动化构建产物上传脚本（零外部依赖，兼容 Node 18/20/22）。
 *
 * 工作流（专供 https://github.com/bonde127001/Prism Building.yml 调用）：
 *   1. artifact 子命令：
 *      - 计算文件大小与 SHA-256；
 *      - 调用 POST /api/ci/releases/presign 申请 15 分钟有效、单文件作用域的 R2 Presigned PUT URL；
 *      - 若同版本+平台+SHA-256 已存在于 R2，自动跳过上传（0 带宽、0 Class A PUT 费用）；
 *      - 直传 Cloudflare R2（不经过 VPS 带宽，GitHub 仓库绝不持有 R2 主密钥）；
 *      - 调用 POST /api/ci/releases/register 写入管理后台「待审核队列」（绝不直接覆盖线上）。
 *
 *   2. changelog 子命令：
 *      - 优先读取 --notes-file 人工商业摘要；缺省时采集上一个 tag 至今的 git commit 主题；
 *      - 调用 POST /api/ci/releases/changelog-draft，由服务端脱敏概括 + 敏感词硬扫描后存为草稿，
 *        等待管理员在官网后台「发布审核」确认后才会对外公开。
 *
 * 环境变量：
 *   PRISM_CI_RELEASE_TOKEN  （必填，除非传 --optional-if-no-token）
 *   PRISM_API_BASE          （可选，默认 https://prism.sarl）
 */

import { createHash } from 'node:crypto';
import { createReadStream, existsSync, readFileSync, statSync } from 'node:fs';
import { basename } from 'node:path';
import { execSync } from 'node:child_process';

const SUPPORTED_PLATFORMS = new Set(['macos-arm64', 'macos-x64', 'ios', 'android']);

function parseArgs(argv) {
  const mode = argv[0];
  const opts = {};
  for (let i = 1; i < argv.length; i++) {
    const cur = argv[i];
    if (!cur.startsWith('--')) continue;
    const key = cur.slice(2);
    const next = argv[i + 1];
    if (!next || next.startsWith('--')) {
      opts[key] = true;
    } else {
      opts[key] = next;
      i += 1;
    }
  }
  return { mode, opts };
}

function sha256File(filePath) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    const stream = createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

async function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function apiJson(apiBase, token, path, payload, retries = 3) {
  const url = `${apiBase.replace(/\/+$/, '')}${path}`;
  let lastErr;
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      const res = await fetch(url, {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${token}`,
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'User-Agent': 'Prism-CI-Uploader/1.0',
        },
        body: JSON.stringify(payload),
      });
      const text = await res.text();
      let data = {};
      try {
        data = text ? JSON.parse(text) : {};
      } catch {
        data = { raw: text.slice(0, 400) };
      }
      if (res.ok) return data;
      // 4xx 与 507（R2 免费额度保护）不重试，直接暴露清晰提示
      if ((res.status >= 400 && res.status < 500) || res.status === 507) {
        throw new Error(`HTTP ${res.status} (${data.error || 'error'}): ${data.message || text.slice(0, 300)}`);
      }
      lastErr = new Error(`HTTP ${res.status}: ${data.message || text.slice(0, 300)}`);
    } catch (err) {
      if (err instanceof Error && /^HTTP (?:4\d\d|507)\b/.test(err.message)) {
        throw err;
      }
      lastErr = err;
    }
    if (attempt < retries) {
      const wait = attempt * 2000;
      console.warn(`[staging] ${path} attempt ${attempt} failed, retrying in ${wait}ms...`);
      await sleep(wait);
    }
  }
  throw lastErr;
}

async function uploadToPresignedUrl(uploadUrl, filePath, fileSize, contentType, retries = 3) {
  let lastErr;
  for (let attempt = 1; attempt <= retries; attempt++) {
    try {
      const body = readFileSync(filePath);
      // 严禁附带未列入 X-Amz-SignedHeaders 的 x-amz-* 头（否则 R2 SigV4 返回 403 SignatureDoesNotMatch）；
      // 服务端 /download/:slug/:platform 已直接从 releases/v{version}/{platform}/{filename} 提取下载文件名。
      const res = await fetch(uploadUrl, {
        method: 'PUT',
        headers: {
          'Content-Type': contentType || 'application/octet-stream',
          'Content-Length': String(fileSize),
        },
        body,
      });
      if (res.ok) return;
      const errText = await res.text().catch(() => '');
      const msg = `R2 PUT failed with HTTP ${res.status}: ${errText.slice(0, 300)}`;
      if (res.status >= 400 && res.status < 500) {
        throw new Error(msg);
      }
      lastErr = new Error(msg);
    } catch (err) {
      if (err instanceof Error && /^R2 PUT failed with HTTP 4\d\d\b/.test(err.message)) {
        throw err;
      }
      lastErr = err;
    }
    if (attempt < retries) {
      const wait = attempt * 3000;
      console.warn(`[staging] R2 PUT attempt ${attempt} failed, retrying in ${wait}ms...`);
      await sleep(wait);
    }
  }
  throw lastErr;
}

function collectGitCommits(sinceTag) {
  try {
    let range = '';
    if (sinceTag) {
      range = `${sinceTag}..HEAD`;
    } else {
      let prev = '';
      try {
        prev = execSync('git describe --tags --abbrev=0 HEAD^', {
          encoding: 'utf-8',
          stdio: ['ignore', 'pipe', 'ignore'],
        }).trim();
      } catch {
        prev = '';
      }
      range = prev ? `${prev}..HEAD` : '-n 15';
    }
    const raw = execSync(`git log ${range} --no-merges --pretty=format:%s`, {
      encoding: 'utf-8',
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim();
    if (!raw) return [];
    return raw
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 25);
  } catch {
    return [];
  }
}

async function runArtifact(opts, apiBase, token) {
  const version = String(opts.version || '').replace(/^[vV]/, '').trim();
  const tagName = String(opts.tag || (version ? `v${version}` : '')).trim();
  const platform = String(opts.platform || '').trim().toLowerCase();
  const filePath = String(opts.file || '').trim();
  const repository = String(opts.repo || process.env.GITHUB_REPOSITORY || '').trim();
  const commitSha = String(opts.commit || process.env.GITHUB_SHA || '').trim() || undefined;
  const runUrl = String(opts['run-url'] || '').trim() || undefined;

  if (!version) throw new Error('Missing --version');
  if (!SUPPORTED_PLATFORMS.has(platform)) {
    throw new Error(`Unsupported --platform "${platform}". Allowed: ${[...SUPPORTED_PLATFORMS].join(', ')}`);
  }
  if (!filePath || !existsSync(filePath)) {
    throw new Error(`Installer file not found: ${filePath}`);
  }
  if (!repository) throw new Error('Missing --repo (or GITHUB_REPOSITORY)');

  const st = statSync(filePath);
  if (!st.isFile() || st.size <= 0) {
    throw new Error(`Invalid installer file size: ${st.size}`);
  }
  const filename = String(opts.filename || basename(filePath)).trim();
  console.log(`[staging] Hashing ${filename} (${(st.size / (1024 * 1024)).toFixed(2)} MB)...`);
  const sha256 = await sha256File(filePath);
  console.log(`[staging] SHA-256: ${sha256}`);

  const presign = await apiJson(apiBase, token, '/api/ci/releases/presign', {
    repository,
    version,
    platform,
    filename,
    file_size: st.size,
    sha256,
  });

  if (presign.skip_upload || presign.already_exists) {
    console.log(`[staging] Identical SHA-256 already exists in R2 (${presign.r2_key}), skipped PUT (0 Class A ops).`);
  } else {
    if (!presign.upload_url) {
      throw new Error('Presign endpoint did not return upload_url');
    }
    console.log(`[staging] Uploading straight to R2 -> ${presign.r2_key}...`);
    const t0 = Date.now();
    await uploadToPresignedUrl(
      presign.upload_url,
      filePath,
      st.size,
      presign.content_type,
    );
    console.log(`[staging] R2 PUT completed in ${((Date.now() - t0) / 1000).toFixed(1)}s.`);
  }

  const reg = await apiJson(apiBase, token, '/api/ci/releases/register', {
    repository,
    version,
    tag_name: tagName,
    platform,
    filename: presign.filename || filename,
    r2_key: presign.r2_key,
    file_size: st.size,
    sha256,
    commit_sha: commitSha,
    workflow_run_url: runUrl,
  });

  console.log(
    `[staging] Registered v${reg.version} (${reg.platform}) -> batch ${reg.batch_id} | ready ${reg.ready_platforms.length}/${reg.total_platforms} [${reg.ready_platforms.join(', ')}] | status=${reg.status} (awaiting admin approval)`,
  );
}

async function runChangelog(opts, apiBase, token) {
  const version = String(opts.version || '').replace(/^[vV]/, '').trim();
  const tagName = String(opts.tag || (version ? `v${version}` : '')).trim();
  const repository = String(opts.repo || process.env.GITHUB_REPOSITORY || '').trim();
  const commitSha = String(opts.commit || process.env.GITHUB_SHA || '').trim() || undefined;
  const runUrl = String(opts['run-url'] || '').trim() || undefined;
  const overwrite = opts.overwrite === true;

  if (!version) throw new Error('Missing --version');
  if (!repository) throw new Error('Missing --repo (or GITHUB_REPOSITORY)');

  let releaseNotes = typeof opts.notes === 'string' ? opts.notes.trim() : '';
  const notesFile = typeof opts['notes-file'] === 'string' ? opts['notes-file'].trim() : '';
  if (!releaseNotes && notesFile && existsSync(notesFile)) {
    releaseNotes = readFileSync(notesFile, 'utf-8').trim();
    if (releaseNotes) {
      console.log(`[staging] Loaded release notes from ${notesFile} (${releaseNotes.length} chars).`);
    }
  }

  let commits = [];
  if (!releaseNotes && opts['commits-from-git']) {
    commits = collectGitCommits(typeof opts['since-tag'] === 'string' ? opts['since-tag'] : '');
    console.log(`[staging] Collected ${commits.length} git commit subject(s) for server-side sanitized summary.`);
  }

  if (!releaseNotes && commits.length === 0) {
    console.log('[staging] No release notes or git commits supplied; skipping changelog draft.');
    return;
  }

  const res = await apiJson(apiBase, token, '/api/ci/releases/changelog-draft', {
    repository,
    version,
    tag_name: tagName,
    commit_sha: commitSha,
    workflow_run_url: runUrl,
    release_notes: releaseNotes || undefined,
    commits: commits.length > 0 ? commits : undefined,
    overwrite,
  });

  if (res.skipped) {
    console.log(`[staging] Changelog draft skipped (${res.reason}).`);
  } else {
    console.log(
      `[staging] Changelog draft saved for v${res.version}: source=${res.source}, items=${res.count}, warnings=${res.warnings_count} (awaiting admin approval).`,
    );
  }
}

async function main() {
  const { mode, opts } = parseArgs(process.argv.slice(2));
  if (mode !== 'artifact' && mode !== 'changelog') {
    console.error(
      'Usage:\n' +
        '  node scripts/upload-release-staging.mjs artifact --version 0.4.46 --platform <macos-arm64|macos-x64|ios|android> --file <path> [--repo owner/repo]\n' +
        '  node scripts/upload-release-staging.mjs changelog --version 0.4.46 [--notes-file path] [--commits-from-git] [--repo owner/repo]',
    );
    process.exit(2);
  }

  const token = (process.env.PRISM_CI_RELEASE_TOKEN || '').trim();
  const apiBase = (process.env.PRISM_API_BASE || 'https://prism.sarl').trim();
  if (!token) {
    if (opts['optional-if-no-token']) {
      console.log('[staging] PRISM_CI_RELEASE_TOKEN not set; skipping R2 staging upload cleanly.');
      return;
    }
    console.error('[staging] Missing PRISM_CI_RELEASE_TOKEN environment variable.');
    process.exit(1);
  }

  if (mode === 'artifact') {
    await runArtifact(opts, apiBase, token);
  } else {
    await runChangelog(opts, apiBase, token);
  }
}

main().catch((err) => {
  console.error('[staging] ERROR:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
