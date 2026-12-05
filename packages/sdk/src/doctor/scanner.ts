import fs from "fs";
import path from "path";

export interface Finding {
  severity: "HIGH" | "MEDIUM" | "LOW";
  category: "exposed_secret" | "destructive_sql" | "ungoverned_tool" | "unguarded_call";
  message: string;
  filePath: string;
  lineNumber: number;
}

export interface DiscoveredTool {
  name: string;
  filePath: string;
  lineNumber: number;
  isGoverned: boolean;
  governanceType?: "gate_wrap" | "mcp_proxy";
  hasNetworkCall?: boolean;
  hasFsWrite?: boolean;
  hasDirectDb?: boolean;
  hasDestructiveSql?: boolean;
}

export interface DoctorReport {
  detectedFrameworks: string[];
  tools: DiscoveredTool[];
  governanceCoverage: {
    totalTools: number;
    governedTools: number;
    percentage: number;
    limitationNote: string;
  };
  findings: Finding[];
}

const SECRET_PATTERNS: { name: string; regex: RegExp }[] = [
  { name: "Anthropic API Key", regex: /\bsk-ant-[a-zA-Z0-9_-]{20,}\b/ },
  { name: "OpenAI API Key", regex: /\bsk-(?!ant-)[a-zA-Z0-9_-]{20,}\b/ },
  { name: "Sonnev Gate Live Key", regex: /\bsg_live_[a-zA-Z0-9_-]{16,}\b/ },
  { name: "GitHub Personal Access Token", regex: /\bghp_[a-zA-Z0-9]{36}\b/ },
  { name: "Slack Bot Token", regex: /\bxoxb-[0-9]{10,}-[0-9]{10,}-[a-zA-Z0-9]{24}\b/ },
  {
    name: "Hardcoded API Key/Secret",
    regex: /(?:api_?key|apiKey|secret_?key|secretKey|auth_?token|authToken)\s*[:=]\s*["'](?!(?:process\.env|env\.|\$|[A-Z_]+_KEY))[a-zA-Z0-9_\-./+=]{16,}["']/i,
  },
];

const DESTRUCTIVE_SQL_REGEX = /\b(DROP\s+(?:TABLE|VIEW|SCHEMA|DATABASE|INDEX)|TRUNCATE(?:\s+TABLE)?|DELETE\s+FROM\s+["`\w.]+(?:\s*;|\s*$|\s+WHERE\s+(?:1\s*=\s*1|true|'1'\s*=\s*'1')))\b/i;

const IGNORED_DIRS = new Set([
  "node_modules",
  ".git",
  "dist",
  "build",
  ".next",
  ".turbo",
  "coverage",
]);

/**
 * Recursively scans directory for JS/TS source files.
 */
function findSourceFiles(dir: string, fileList: string[] = []): string[] {
  if (!fs.existsSync(dir)) return fileList;

  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isDirectory()) {
      if (!IGNORED_DIRS.has(entry.name)) {
        findSourceFiles(path.join(dir, entry.name), fileList);
      }
    } else if (
      entry.isFile() &&
      /\.(?:ts|tsx|js|jsx|mjs|cjs)$/.test(entry.name) &&
      !entry.name.endsWith(".d.ts")
    ) {
      fileList.push(path.join(dir, entry.name));
    }
  }
  return fileList;
}

/**
 * Detects AI agent frameworks present in the target directory.
 */
export function detectFrameworks(targetDir: string): string[] {
  const frameworks: Set<string> = new Set();
  const pkgPath = path.join(targetDir, "package.json");

  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf-8"));
      const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };

      if (deps["@langchain/core"] || deps["langchain"]) frameworks.add("LangChain");
      if (deps["@langchain/langgraph"]) frameworks.add("LangGraph");
      if (deps["openai"]) frameworks.add("OpenAI Agents / SDK");
      if (deps["ai"] || Object.keys(deps).some((k) => k.startsWith("@ai-sdk/"))) frameworks.add("Vercel AI SDK");
      if (deps["@anthropic-ai/sdk"]) frameworks.add("Anthropic SDK");
      if (deps["@modelcontextprotocol/sdk"]) frameworks.add("Model Context Protocol (MCP)");
    } catch {}
  }

  // Check for MCP configuration files
  const mcpConfigs = ["mcp.json", "claude_desktop_config.json", ".mcp.json"];
  for (const cfg of mcpConfigs) {
    if (fs.existsSync(path.join(targetDir, cfg))) {
      frameworks.add("Model Context Protocol (MCP)");
      break;
    }
  }

  return Array.from(frameworks);
}

/**
 * Scans a project offline and generates a comprehensive governance health report.
 */
export function scanProject(targetDir: string): DoctorReport {
  const resolvedDir = path.resolve(process.cwd(), targetDir);
  const detectedFrameworks = detectFrameworks(resolvedDir);
  const sourceFiles = findSourceFiles(resolvedDir);

  const tools: DiscoveredTool[] = [];
  const findings: Finding[] = [];

  for (const filePath of sourceFiles) {
    const relPath = path.relative(resolvedDir, filePath).replace(/\\/g, "/");
    let content = "";
    try {
      content = fs.readFileSync(filePath, "utf-8");
    } catch {
      continue;
    }

    const lines = content.split("\n");

    // 1. Scan for exposed secret patterns (NEVER output token values)
    for (let lineIdx = 0; lineIdx < lines.length; lineIdx++) {
      const line = lines[lineIdx]!;
      const lineNum = lineIdx + 1;

      // Skip comments or test mock keys
      if (line.trim().startsWith("//") || line.trim().startsWith("*")) continue;
      if (line.includes("mock_") || line.includes("test_mock") || line.includes("dummy_")) continue;

      for (const pattern of SECRET_PATTERNS) {
        if (pattern.regex.test(line)) {
          findings.push({
            severity: "HIGH",
            category: "exposed_secret",
            message: `detected ${pattern.name} at ${relPath}:${lineNum}`,
            filePath: relPath,
            lineNumber: lineNum,
          });
          break; // Avoid duplicate reports on same line
        }
      }

      // 2. Scan for destructive SQL statements
      if (DESTRUCTIVE_SQL_REGEX.test(line)) {
        findings.push({
          severity: "HIGH",
          category: "destructive_sql",
          message: `Destructive SQL statement detected at ${relPath}:${lineNum}`,
          filePath: relPath,
          lineNumber: lineNum,
        });
      }
    }

    // 3. Scan for Tool Definitions (LangChain, OpenAI, Vercel AI, generic tools)
    // Matches: tool({ name: "..." }), new DynamicTool({ name: "..." }), { type: "function", function: { name: "..." } }
    // or toolName: { description: "...", execute: ... }
    const toolRegex = /(?:const|let|var)\s+([a-zA-Z0-9_]+)\s*=\s*(?:tool|new\s+Dynamic(?:Structured)?Tool)\s*\(\s*(?:\{[^}]*name:\s*["']([a-zA-Z0-9_-]+)["']|async|\()/g;
    let match: RegExpExecArray | null;

    while ((match = toolRegex.exec(content)) !== null) {
      const variableName = match[1] || "unnamedTool";
      const toolName = match[2] || variableName;
      const index = match.index;
      const lineNumber = content.substring(0, index).split("\n").length;

      // Check tool block for Gate wrapping
      // Search following 600 characters for gate.wrap
      const snippet = content.substring(index, index + 600);
      const isGoverned =
        snippet.includes("gate.wrap") ||
        snippet.includes("gate.execute") ||
        snippet.includes("wrapTool") ||
        content.includes(`gate.wrap(${variableName})`) ||
        content.includes(`gate.wrap(${toolName})`);

      const hasNetwork =
        snippet.includes("fetch(") ||
        snippet.includes("axios.") ||
        snippet.includes("http.request(") ||
        snippet.includes("https.request(");

      const hasFs =
        snippet.includes("fs.writeFile") ||
        snippet.includes("fs.promises.writeFile") ||
        snippet.includes("fs.appendFile");

      const hasDb =
        snippet.includes(".query(") ||
        snippet.includes("prisma.") ||
        snippet.includes("drizzle(") ||
        snippet.includes(".execute(");

      const hasDestructive = DESTRUCTIVE_SQL_REGEX.test(snippet);

      tools.push({
        name: toolName,
        filePath: relPath,
        lineNumber,
        isGoverned,
        governanceType: isGoverned ? "gate_wrap" : undefined,
        hasNetworkCall: hasNetwork,
        hasFsWrite: hasFs,
        hasDirectDb: hasDb,
        hasDestructiveSql: hasDestructive,
      });

      if (!isGoverned) {
        if (hasNetwork || hasFs || hasDb) {
          findings.push({
            severity: "MEDIUM",
            category: "ungoverned_tool",
            message: `Ungoverned tool '${toolName}' performs unmonitored I/O (network/fs/db) without Gate execution wrapper at ${relPath}:${lineNumber}`,
            filePath: relPath,
            lineNumber,
          });
        } else {
          findings.push({
            severity: "LOW",
            category: "ungoverned_tool",
            message: `Ungoverned tool '${toolName}' defined without Gate execution wrapper at ${relPath}:${lineNumber}`,
            filePath: relPath,
            lineNumber,
          });
        }
      }
    }
  }

  // Calculate coverage
  const totalTools = tools.length;
  const governedTools = tools.filter((t) => t.isGoverned).length;
  const percentage = totalTools > 0 ? Math.round((governedTools / totalTools) * 100) : 100;

  return {
    detectedFrameworks,
    tools,
    governanceCoverage: {
      totalTools,
      governedTools,
      percentage,
      limitationNote: "Static analysis may miss dynamically-constructed tools or indirect wrapping.",
    },
    findings,
  };
}

