import { beforeAll, describe, expect, it } from "vitest";

interface DirentLike {
  name: string;
  isDirectory(): boolean;
}

interface FsLike {
  readFileSync(filePath: string, encoding: "utf8"): string;
  readdirSync(dir: string, opts: { withFileTypes: true }): DirentLike[];
}

interface PathLike {
  join(...segments: string[]): string;
  relative(from: string, to: string): string;
}

declare const process: { cwd(): string };

let fs!: FsLike;
let path!: PathLike;

interface RustParam {
  rustName: string;
  jsName: string;
  optional: boolean;
}

const toCamel = (s: string) => s.replace(/_([a-z0-9])/g, (_, c: string) => c.toUpperCase());

function parseRustCommands(commandsRsPath: string): Map<string, RustParam[]> {
  const src = fs.readFileSync(commandsRsPath, "utf8");
  const cmds = new Map<string, RustParam[]>();
  const re =
    /#\[tauri::command(?:\([^)]*\))?\]\s*(?:#\[[^\]]*\]\s*)*pub\s+(?:async\s+)?fn\s+(\w+)\s*\(([\s\S]*?)\)\s*(?:->|\{)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(src)) !== null) {
    const cmdName = m[1];
    const rawParams = m[2];
    const parts: string[] = [];
    let depth = 0;
    let cur = "";
    for (const ch of rawParams) {
      if (ch === "<" || ch === "(" || ch === "[" || ch === "{") depth++;
      else if (ch === ">" || ch === ")" || ch === "]" || ch === "}") depth--;
      if (ch === "," && depth === 0) {
        parts.push(cur);
        cur = "";
      } else {
        cur += ch;
      }
    }
    if (cur.trim()) parts.push(cur);

    const expected: RustParam[] = [];
    for (const raw of parts) {
      const clean = raw.replace(/\/\/[^\n]*/g, "").trim();
      if (!clean) continue;
      const colon = clean.indexOf(":");
      if (colon < 0) continue;
      const rustName = clean.slice(0, colon).replace(/^mut\s+/, "").trim();
      const rustType = clean.slice(colon + 1).trim();
      if (/^(?:tauri::)?(?:AppHandle|State<|Window|WebviewWindow)/.test(rustType)) {
        continue;
      }
      expected.push({
        rustName,
        jsName: toCamel(rustName),
        optional: /^Option</.test(rustType),
      });
    }
    cmds.set(cmdName, expected);
  }
  return cmds;
}

function parseRegisteredHandlers(libRsPath: string): Set<string> {
  const src = fs.readFileSync(libRsPath, "utf8");
  const m = src.match(/tauri::generate_handler!\[([\s\S]*?)\]/);
  const out = new Set<string>();
  if (!m) return out;
  for (const hit of m[1].matchAll(/ipc::commands::(\w+)/g)) {
    out.add(hit[1]);
  }
  return out;
}

function walkTsFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walkTsFiles(full, out);
    else if (/\.(ts|tsx)$/.test(entry.name) && !/\.test\./.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function extractObjectKeys(objLiteral: string): string[] {
  const inner = objLiteral.slice(1, -1);
  const items: string[] = [];
  let depth = 0;
  let cur = "";
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (ch === "{" || ch === "[" || ch === "(") depth++;
    else if (ch === "}" || ch === "]" || ch === ")") depth--;
    if (ch === "," && depth === 0) {
      items.push(cur.trim());
      cur = "";
    } else {
      cur += ch;
    }
  }
  if (cur.trim()) items.push(cur.trim());
  return items
    .map((item) => {
      const stripped = item
        .replace(/\/\*[\s\S]*?\*\//g, "")
        .replace(/\/\/[^\n]*/g, "")
        .trim();
      const hit = stripped.match(/^(\w+)\s*(?::|$)/);
      return hit ? hit[1] : null;
    })
    .filter((k): k is string => Boolean(k));
}

function parseInvokeCalls(filePath: string): Array<{
  file: string;
  cmd: string;
  argExpr: string;
}> {
  const src = fs.readFileSync(filePath, "utf8");
  const calls: Array<{ file: string; cmd: string; argExpr: string }> = [];
  const headRe = /\b(?:invoke|tauriInvoke)(?:<[^>()]*>)?\s*\(\s*["'](\w+)["']/g;
  let m: RegExpExecArray | null;
  while ((m = headRe.exec(src)) !== null) {
    const cmd = m[1];
    // Skip wrapper definition `tauriInvoke<T>(cmd, args)` (which doesn't have string literal anyway)
    let i = headRe.lastIndex;
    while (i < src.length && /\s/.test(src[i])) i++;
    let argExpr = "";
    if (src[i] === ",") {
      i++;
      const start = i;
      let depth = 0;
      let inStr: string | null = null;
      for (; i < src.length; i++) {
        const ch = src[i];
        if (inStr) {
          if (ch === "\\") i++;
          else if (ch === inStr) inStr = null;
          continue;
        }
        if (ch === '"' || ch === "'" || ch === "`") {
          inStr = ch;
        } else if (ch === "(" || ch === "{" || ch === "[") {
          depth++;
        } else if (ch === ")" || ch === "}" || ch === "]") {
          if (depth === 0 && ch === ")") break;
          depth--;
        }
      }
      argExpr = src.slice(start, i).trim();
    }
    calls.push({ file: path.relative(process.cwd(), filePath), cmd, argExpr });
  }
  return calls;
}

describe("Tauri IPC 契约全量审计（前端 invoke 参数键名 <-> Rust #[tauri::command]）", () => {
  let root = "";
  let rustCommands = new Map<string, RustParam[]>();
  let registered = new Set<string>();

  beforeAll(async () => {
    const fsSpec = "node:fs";
    const pathSpec = "node:path";
    fs = (await import(/* @vite-ignore */ fsSpec)) as FsLike;
    path = (await import(/* @vite-ignore */ pathSpec)) as PathLike;
    root = process.cwd();
    const commandsRs = path.join(root, "src-tauri", "src", "ipc", "commands.rs");
    const libRs = path.join(root, "src-tauri", "src", "lib.rs");
    rustCommands = parseRustCommands(commandsRs);
    registered = parseRegisteredHandlers(libRs);
  });

  it("解析到全部 Rust 命令与 lib.rs 注册表一致", () => {
    expect(rustCommands.size).toBeGreaterThan(50);
    for (const handler of registered) {
      expect(
        rustCommands.has(handler),
        `lib.rs 注册了 ${handler} 但在 commands.rs 未找到 #[tauri::command]`,
      ).toBe(true);
    }
  });

  it("所有前端 invoke() 的命令名、必填参数键名与可选参数键名均与 Rust 严格匹配", () => {
    const files = walkTsFiles(path.join(root, "src"));
    const mismatches: string[] = [];
    let totalCalls = 0;

    for (const file of files) {
      for (const call of parseInvokeCalls(file)) {
        totalCalls++;
        if (!registered.has(call.cmd)) {
          mismatches.push(`${call.file}: invoke("${call.cmd}") 未在 lib.rs generate_handler! 注册`);
          continue;
        }
        const spec = rustCommands.get(call.cmd);
        if (!spec) {
          mismatches.push(`${call.file}: invoke("${call.cmd}") 在 commands.rs 未定义`);
          continue;
        }
        const reqKeys = spec.filter((p) => !p.optional).map((p) => p.jsName);
        const allKeys = new Set(spec.map((p) => p.jsName));

        if (!call.argExpr || call.argExpr === "undefined") {
          if (reqKeys.length > 0) {
            mismatches.push(
              `${call.file}: invoke("${call.cmd}") 未传参，但 Rust 需要 [${reqKeys.join(", ")}]`,
            );
          }
          continue;
        }

        // 支持形如 `mode ? { mode } : undefined` 的三元表达式
        let objText = call.argExpr;
        const ternaryObj = call.argExpr.match(/\?\s*(\{[\s\S]*\})\s*:\s*undefined$/);
        if (ternaryObj) objText = ternaryObj[1];

        if (!objText.startsWith("{")) {
          continue;
        }

        const passedKeys = extractObjectKeys(objText);
        const passedSet = new Set(passedKeys);

        for (const rk of reqKeys) {
          if (!passedSet.has(rk)) {
            mismatches.push(
              `${call.file}: invoke("${call.cmd}") 缺少必填参数 "${rk}"（前端传了 [${passedKeys.join(", ")}]，Rust 期望 [${spec.map((p) => p.jsName + (p.optional ? "?" : "")).join(", ")}]）`,
            );
          }
        }
        for (const pk of passedKeys) {
          if (!allKeys.has(pk)) {
            mismatches.push(
              `${call.file}: invoke("${call.cmd}") 传入了 Rust 不认识的多余键 "${pk}"（Rust 期望 [${spec.map((p) => p.jsName + (p.optional ? "?" : "")).join(", ")}]）`,
            );
          }
        }
      }
    }

    expect(totalCalls).toBeGreaterThan(50);
    expect(mismatches, mismatches.join("\n")).toEqual([]);
  });
});
