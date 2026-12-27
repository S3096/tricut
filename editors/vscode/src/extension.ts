import * as cp from 'child_process';
import * as path from 'path';
import * as vscode from 'vscode';

interface TricutFinding {
  id: string;
  rule_id: string;
  title: string;
  title_zh?: string;
  severity: string;
  cvss?: number;
  owasp_asi?: string[];
  file_path: string;
  line?: number;
  evidence?: string;
  remediation?: string;
  remediation_zh?: string;
  autofix_id?: string;
}

interface TricutScanResult {
  score: number;
  grade: string;
  findings: TricutFinding[];
  trifecta_paths?: unknown[];
  min_cut_plan?: {
    total_paths: number;
    actions?: Array<{ id: string; title: string; title_zh?: string }>;
  };
}

const WATCHED_PATTERN = /(\.mcp\.json|mcp\.json|claude_desktop_config\.json|openclaw\.json|opencode\.json|cc-switch\.json|\.cc-switch[/\\]config\.json|hermes\.ya?ml|\.hermes[/\\]config\.ya?ml|HERMES\.md|\.zed[/\\]settings\.json|\.continue[/\\](?:config\.(?:ya?ml|json)|mcpServers[/\\][^/\\]+\.(?:ya?ml|json))|\.continuerules|\.goosehints|\.aider\.conf\.ya?ml|\.roomodes|cordis\.patch\.ya?ml|SKILL\.md|AGENTS\.md|CLAUDE\.md|GEMINI\.md|\.instructions\.md|\.cursorrules|\.windsurfrules|devcontainer\.json|agent(?:-card)?\.json|docker-compose\.ya?ml|Dockerfile|\.tricut\.ya?ml|settings\.json)$/i;

let diagnosticCollection: vscode.DiagnosticCollection;
let statusBarItem: vscode.StatusBarItem;
let outputChannel: vscode.OutputChannel;
let uiTerminal: vscode.Terminal | undefined;
let lastScanResult: TricutScanResult | undefined;
let lastScanRootPath = '';
let sidebarProvider: TricutSidebarProvider;
let codeLensProvider: TricutCodeLensProvider;

export function activate(context: vscode.ExtensionContext): void {
  diagnosticCollection = vscode.languages.createDiagnosticCollection('tricut');
  outputChannel = vscode.window.createOutputChannel('Tricut Security Auditor');
  sidebarProvider = new TricutSidebarProvider();
  codeLensProvider = new TricutCodeLensProvider();

  statusBarItem = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBarItem.command = 'tricut.openConsole';
  statusBarItem.text = '$(shield) Tricut';
  statusBarItem.tooltip = 'Click to launch Tricut Interactive Attack Graph Console';
  statusBarItem.show();

  context.subscriptions.push(
    diagnosticCollection,
    statusBarItem,
    outputChannel,
    vscode.window.registerTreeDataProvider('tricut.findingsView', sidebarProvider),
    vscode.languages.registerCodeLensProvider([{ scheme: 'file' }], codeLensProvider),
    vscode.commands.registerCommand('tricut.scanWorkspace', () => scanActiveWorkspace(true)),
    vscode.commands.registerCommand('tricut.openConsole', openAttackGraphConsole),
    vscode.commands.registerCommand('tricut.previewFix', previewMinCutAutoFix),
    vscode.commands.registerCommand('tricut.runRedTeam', runRedTeamArena),
    vscode.commands.registerCommand('tricut.probeMCP', probeLiveMCPServer),
    vscode.commands.registerCommand('tricut.vetTarget', vetSkillOrMCP),
    vscode.commands.registerCommand('tricut.attestWorkspace', attestWorkspacePosture),
    vscode.commands.registerCommand('tricut.openTop', openLiveTopMonitor),
    vscode.commands.registerCommand('tricut.openFindingLocation', async (filePath: string, lineNum: number) => {
      if (!filePath) {
        return;
      }
      try {
        const doc = await vscode.workspace.openTextDocument(vscode.Uri.file(filePath));
        const editor = await vscode.window.showTextDocument(doc);
        const pos = new vscode.Position(Math.max(0, (lineNum || 1) - 1), 0);
        editor.selection = new vscode.Selection(pos, pos);
        editor.revealRange(new vscode.Range(pos, pos), vscode.TextEditorRevealType.InCenter);
      } catch (err) {
        void vscode.window.showWarningMessage(`Tricut could not open "${filePath}": ${String(err)}`);
      }
    }),
    vscode.languages.registerCodeActionsProvider(
      [{ scheme: 'file' }],
      new TricutQuickFixProvider(),
      { providedCodeActionKinds: [vscode.CodeActionKind.QuickFix] }
    ),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      const cfg = vscode.workspace.getConfiguration('tricut');
      if (cfg.get<boolean>('scanOnSave', true) && WATCHED_PATTERN.test(doc.fileName)) {
        void scanActiveWorkspace(false);
      }
    })
  );

  void scanActiveWorkspace(false);
}

export function deactivate(): void {
  if (uiTerminal) {
    uiTerminal.dispose();
  }
}

function getConfig(): { binary: string; lang: 'en' | 'zh'; port: number } {
  const cfg = vscode.workspace.getConfiguration('tricut');
  const binary = cfg.get<string>('binaryPath', 'tricut').trim() || 'tricut';
  const lang = cfg.get<string>('language', 'en') === 'zh' ? 'zh' : 'en';
  const port = cfg.get<number>('consolePort', 8765);
  return { binary, lang, port };
}

function getPrimaryWorkspacePath(): string | undefined {
  return vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
}

function execTricut(
  binary: string,
  args: string[],
  cwd: string
): Promise<{ stdout: string; stderr: string; code: number; errnoCode?: string }> {
  return new Promise((resolve) => {
    cp.execFile(binary, args, { cwd, maxBuffer: 16 * 1024 * 1024 }, (err, stdout, stderr) => {
      const rawCode = err ? (err as NodeJS.ErrnoException & { code?: number | string }).code : undefined;
      const errnoCode = typeof rawCode === 'string' ? rawCode : undefined;
      const exitCode = typeof rawCode === 'number' ? rawCode : err ? 1 : 0;
      resolve({ stdout: stdout ?? '', stderr: stderr ?? '', code: exitCode, errnoCode });
    });
  });
}

async function scanActiveWorkspace(notifyUser: boolean): Promise<void> {
  const rootPath = getPrimaryWorkspacePath();
  if (!rootPath) {
    return;
  }
  const { binary, lang } = getConfig();
  statusBarItem.text = '$(sync~spin) Tricut Scanning...';

  const res = await execTricut(binary, ['scan', '--repo', rootPath, '--format', 'json', '--lang', lang], rootPath);
  if (!res.stdout.trim()) {
    if (res.errnoCode === 'ENOENT') {
      statusBarItem.text = '$(warning) Tricut CLI Missing';
      statusBarItem.tooltip = `Install tricut or set tricut.binaryPath (${res.stderr.trim() || 'binary not found'})`;
      if (notifyUser) {
        void vscode.window.showWarningMessage(
          `Tricut binary "${binary}" not found. Set "tricut.binaryPath" in settings or install tricut.`
        );
      }
    } else {
      const errDetail = res.stderr.trim() || `exit code ${res.code}`;
      outputChannel.appendLine(`[tricut] Scan failed (${res.errnoCode ?? res.code}): ${errDetail}`);
      statusBarItem.text = '$(error) Tricut Scan Failed';
      statusBarItem.tooltip = `Tricut scan failed: ${errDetail}`;
      if (notifyUser) {
        void vscode.window.showErrorMessage(`Tricut scan failed: ${errDetail}`);
      }
    }
    return;
  }

  let parsed: TricutScanResult;
  try {
    parsed = JSON.parse(res.stdout) as TricutScanResult;
  } catch (e) {
    outputChannel.appendLine(`[tricut] Failed to parse JSON scan result: ${String(e)}`);
    statusBarItem.text = '$(error) Tricut Parse Error';
    return;
  }

  lastScanResult = parsed;
  lastScanRootPath = rootPath;
  publishDiagnostics(rootPath, parsed.findings ?? [], lang);
  updateStatusBar(parsed, lang);
  sidebarProvider.refresh(rootPath, parsed, lang);
  codeLensProvider.refresh();

  if (notifyUser) {
    const chains = parsed.trifecta_paths?.length ?? 0;
    const msg = lang === 'zh'
      ? `Tricut 扫描完成：评分 ${parsed.score}/100 (${parsed.grade}) · 发现 ${parsed.findings.length} 项风险 · ${chains} 条致命三要素链`
      : `Tricut scan complete: ${parsed.score}/100 (${parsed.grade}) · ${parsed.findings.length} finding(s) · ${chains} Lethal Trifecta chain(s)`;
    const openLabel = lang === 'zh' ? '打开攻击图控制台' : 'Open Attack Graph';
    const picked = await vscode.window.showInformationMessage(msg, openLabel);
    if (picked === openLabel) {
      void openAttackGraphConsole();
    }
  }
}

function publishDiagnostics(rootPath: string, findings: TricutFinding[], lang: 'en' | 'zh'): void {
  diagnosticCollection.clear();
  const byFile = new Map<string, vscode.Diagnostic[]>();

  for (const f of findings) {
    if (!f.file_path) {
      continue;
    }
    const fullPath = path.isAbsolute(f.file_path) ? f.file_path : path.join(rootPath, f.file_path);
    const lineIdx = Math.max(0, (f.line ?? 1) - 1);
    const range = new vscode.Range(lineIdx, 0, lineIdx, 200);
    const title = lang === 'zh' && f.title_zh ? f.title_zh : f.title;
    const rem = lang === 'zh' && f.remediation_zh ? f.remediation_zh : (f.remediation ?? '');
    const asi = f.owasp_asi && f.owasp_asi.length > 0 ? ` [${f.owasp_asi.join(', ')}]` : '';
    const msg = rem ? `${title}${asi}\nFix: ${rem}` : `${title}${asi}`;

    const diag = new vscode.Diagnostic(range, msg, mapSeverity(f.severity));
    diag.source = 'Tricut';
    diag.code = f.rule_id;

    const existing = byFile.get(fullPath) ?? [];
    existing.push(diag);
    byFile.set(fullPath, existing);
  }

  for (const [filePath, diags] of byFile.entries()) {
    diagnosticCollection.set(vscode.Uri.file(filePath), diags);
  }
}

function mapSeverity(sev: string): vscode.DiagnosticSeverity {
  switch ((sev || '').toLowerCase()) {
    case 'critical':
    case 'high':
      return vscode.DiagnosticSeverity.Error;
    case 'medium':
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

function updateStatusBar(parsed: TricutScanResult, lang: 'en' | 'zh'): void {
  const chains = parsed.trifecta_paths?.length ?? 0;
  const cuts = parsed.min_cut_plan?.actions?.length ?? 0;
  const icon = parsed.score >= 85 ? '$(shield)' : parsed.score >= 60 ? '$(warning)' : '$(flame)';
  statusBarItem.text = `${icon} Tricut ${parsed.score}/100 (${parsed.grade})`;
  statusBarItem.backgroundColor = parsed.score < 60
    ? new vscode.ThemeColor('statusBarItem.errorBackground')
    : parsed.score < 85
      ? new vscode.ThemeColor('statusBarItem.warningBackground')
      : undefined;
  statusBarItem.tooltip = lang === 'zh'
    ? `Tricut AI/MCP 安全态势：${parsed.score}/100 (${parsed.grade})\n致命三要素链：${chains} 条 · 最小割修复：${cuts} 步\n点击启动交互式攻击图控制台`
    : `Tricut AI/MCP Posture: ${parsed.score}/100 (${parsed.grade})\nLethal Trifecta Chains: ${chains} · Min-Cut Fixes: ${cuts}\nClick to open interactive Attack Graph Console`;
}

function normalizeForMatch(p: string): string {
  const resolved = path.resolve(p);
  return process.platform === 'linux' ? resolved : resolved.toLowerCase();
}

async function openAttackGraphConsole(): Promise<void> {
  const rootPath = getPrimaryWorkspacePath();
  if (!rootPath) {
    return;
  }
  const { binary, lang, port } = getConfig();
  const safePort = Math.max(1, Math.min(65535, Math.floor(Number(port) || 8765)));
  if (uiTerminal) {
    uiTerminal.dispose();
  }
  uiTerminal = vscode.window.createTerminal({
    name: 'Tricut Command Center',
    cwd: rootPath,
    shellPath: binary,
    shellArgs: ['up', '--repo', rootPath, '--port', String(safePort), '--lang', lang],
  });
  uiTerminal.show(true);
  setTimeout(() => {
    void vscode.env.openExternal(vscode.Uri.parse(`http://127.0.0.1:${safePort}`));
  }, 1200);
}

async function previewMinCutAutoFix(): Promise<void> {
  const rootPath = getPrimaryWorkspacePath();
  if (!rootPath) {
    return;
  }
  const { binary, lang } = getConfig();
  const res = await execTricut(binary, ['fix', '--repo', rootPath, '--lang', lang], rootPath);
  outputChannel.clear();
  outputChannel.appendLine(res.stdout || res.stderr || 'No auto-fixable findings detected.');
  outputChannel.show(true);
}

async function runRedTeamArena(): Promise<void> {
  const rootPath = getPrimaryWorkspacePath() ?? process.cwd();
  const { binary, lang } = getConfig();
  const res = await execTricut(binary, ['redteam', '--lang', lang], rootPath);
  outputChannel.clear();
  outputChannel.appendLine(res.stdout || res.stderr);
  outputChannel.show(true);
}

async function probeLiveMCPServer(): Promise<void> {
  const rootPath = getPrimaryWorkspacePath() ?? process.cwd();
  const { binary, lang } = getConfig();
  const target = await vscode.window.showInputBox({
    prompt: 'Enter HTTP MCP server URL to probe (leave empty for built-in --demo showcase)',
    placeHolder: 'http://127.0.0.1:3000/mcp',
  });
  if (target === undefined) {
    return;
  }
  const args = target.trim() ? ['probe', '--url', target.trim(), '--lang', lang] : ['probe', '--demo', '--lang', lang];
  const res = await execTricut(binary, args, rootPath);
  outputChannel.clear();
  outputChannel.appendLine(res.stdout || res.stderr);
  outputChannel.show(true);
}

async function vetSkillOrMCP(): Promise<void> {
  const rootPath = getPrimaryWorkspacePath() ?? process.cwd();
  const activeFile = vscode.window.activeTextEditor?.document.uri.fsPath;
  const { binary, lang } = getConfig();
  const target = await vscode.window.showInputBox({
    prompt: lang === 'zh'
      ? '输入要安装前准入体检的 Skill 路径、目录或远程 HTTP MCP URL'
      : 'Enter a local skill/directory path or live HTTP MCP URL to vet (SAFE / REVIEW / BLOCK)',
    value: activeFile || rootPath,
  });
  if (!target || !target.trim()) {
    return;
  }
  const res = await execTricut(binary, ['vet', target.trim(), '--lang', lang], rootPath);
  outputChannel.clear();
  outputChannel.appendLine(res.stdout || res.stderr);
  outputChannel.show(true);
  if (res.code === 0) {
    void vscode.window.showInformationMessage(res.stdout.trim() || `Tricut Vet passed: ${target.trim()}`);
  } else {
    void vscode.window.showWarningMessage(res.stdout.trim() || res.stderr.trim() || `Tricut Vet blocked: ${target.trim()}`);
  }
}

async function attestWorkspacePosture(): Promise<void> {
  const rootPath = getPrimaryWorkspacePath();
  if (!rootPath) {
    return;
  }
  const { binary, lang } = getConfig();
  const outPath = path.join(rootPath, 'tricut-posture.intoto.json');
  const res = await execTricut(binary, ['attest', '--repo', rootPath, '--out', outPath, '--lang', lang], rootPath);
  outputChannel.clear();
  outputChannel.appendLine(res.stdout || res.stderr);
  outputChannel.show(true);
  if (res.code === 0) {
    void vscode.window.showInformationMessage(
      lang === 'zh'
        ? `已生成 Ed25519 In-Toto v1 安全态势证明：${outPath}`
        : `Generated Ed25519 In-Toto v1 posture attestation: ${outPath}`
    );
  }
}

async function openLiveTopMonitor(): Promise<void> {
  const rootPath = getPrimaryWorkspacePath() ?? process.cwd();
  const { binary, lang, port } = getConfig();
  const safePort = Math.max(1, Math.min(65535, Math.floor(Number(port) || 8765)));
  const term = vscode.window.createTerminal({
    name: 'Tricut Top Monitor',
    cwd: rootPath,
    shellPath: binary,
    shellArgs: ['top', '--hub', '--url', `http://127.0.0.1:${safePort}`, '--lang', lang],
  });
  term.show(true);
}

class TricutQuickFixProvider implements vscode.CodeActionProvider {
  provideCodeActions(
    _doc: vscode.TextDocument,
    _range: vscode.Range,
    context: vscode.CodeActionContext
  ): vscode.CodeAction[] {
    const tricutDiags = context.diagnostics.filter((d) => d.source === 'Tricut');
    if (tricutDiags.length === 0) {
      return [];
    }
    const previewFix = new vscode.CodeAction(
      'Tricut: Preview Rollback-Safe Min-Cut Auto-Fix Diff',
      vscode.CodeActionKind.QuickFix
    );
    previewFix.command = { command: 'tricut.previewFix', title: 'Preview Min-Cut Auto-Fix' };
    previewFix.diagnostics = tricutDiags;
    previewFix.isPreferred = true;

    const openGraph = new vscode.CodeAction(
      'Tricut: Inspect in Interactive Attack Graph Console',
      vscode.CodeActionKind.QuickFix
    );
    openGraph.command = { command: 'tricut.openConsole', title: 'Open Attack Graph Console' };
    openGraph.diagnostics = tricutDiags;

    return [previewFix, openGraph];
  }
}

class TricutCodeLensProvider implements vscode.CodeLensProvider {
  private readonly onDidChangeEmitter = new vscode.EventEmitter<void>();
  readonly onDidChangeCodeLenses = this.onDidChangeEmitter.event;

  refresh(): void {
    this.onDidChangeEmitter.fire();
  }

  provideCodeLenses(doc: vscode.TextDocument): vscode.CodeLens[] {
    if (!WATCHED_PATTERN.test(doc.fileName) || !lastScanResult) {
      return [];
    }
    const docKey = normalizeForMatch(doc.fileName);
    const baseRoot = lastScanRootPath || getPrimaryWorkspacePath() || '';
    const matching = (lastScanResult.findings ?? []).filter((f) => {
      if (!f.file_path) {
        return false;
      }
      const abs = path.isAbsolute(f.file_path)
        ? f.file_path
        : baseRoot ? path.join(baseRoot, f.file_path) : f.file_path;
      return normalizeForMatch(abs) === docKey;
    });
    const lenses: vscode.CodeLens[] = [];
    let anchorLine = 0;
    const text = doc.getText();
    const mcpMatch = /"(?:mcpServers|mcp_servers|servers)"\s*:/.exec(text);
    if (mcpMatch) {
      anchorLine = doc.positionAt(mcpMatch.index).line;
    }
    const range = new vscode.Range(anchorLine, 0, anchorLine, 0);
    const badge = matching.length > 0
      ? `$(warning) Tricut: ${matching.length} finding(s) · Workspace ${lastScanResult.score}/100 (${lastScanResult.grade})`
      : `$(shield) Tricut: Clean · Workspace ${lastScanResult.score}/100 (${lastScanResult.grade})`;

    lenses.push(
      new vscode.CodeLens(range, { title: badge, command: 'tricut.openConsole' }),
      new vscode.CodeLens(range, { title: '$(sparkle) Preview Min-Cut Fix', command: 'tricut.previewFix' })
    );
    return lenses;
  }
}

class TricutTreeItem extends vscode.TreeItem {
  readonly children?: TricutTreeItem[];
  constructor(
    label: string,
    collapsibleState: vscode.TreeItemCollapsibleState,
    children?: TricutTreeItem[],
    command?: vscode.Command,
    description?: string
  ) {
    super(label, collapsibleState);
    this.children = children;
    this.command = command;
    this.description = description;
  }
}

class TricutSidebarProvider implements vscode.TreeDataProvider<TricutTreeItem> {
  private readonly emitter = new vscode.EventEmitter<TricutTreeItem | undefined>();
  readonly onDidChangeTreeData = this.emitter.event;
  private rootPath = '';
  private data: TricutScanResult | undefined;
  private lang: 'en' | 'zh' = 'en';

  refresh(rootPath: string, data: TricutScanResult, lang: 'en' | 'zh'): void {
    this.rootPath = rootPath;
    this.data = data;
    this.lang = lang;
    this.emitter.fire(undefined);
  }

  getTreeItem(element: TricutTreeItem): vscode.TreeItem {
    return element;
  }

  getChildren(element?: TricutTreeItem): TricutTreeItem[] {
    if (element) {
      return element.children ?? [];
    }
    if (!this.data) {
      return [
        new TricutTreeItem(
          'Click to run Tricut Scan',
          vscode.TreeItemCollapsibleState.None,
          undefined,
          { command: 'tricut.scanWorkspace', title: 'Scan Workspace' }
        )
      ];
    }
    const chains = this.data.trifecta_paths?.length ?? 0;
    const summaryItem = new TricutTreeItem(
      `Posture: ${this.data.score}/100 (${this.data.grade})`,
      vscode.TreeItemCollapsibleState.None,
      undefined,
      { command: 'tricut.openConsole', title: 'Open Attack Graph' },
      `${chains} Lethal Chains`
    );

    const cutItems = (this.data.min_cut_plan?.actions ?? []).map((a) =>
      new TricutTreeItem(
        this.lang === 'zh' && a.title_zh ? a.title_zh : a.title,
        vscode.TreeItemCollapsibleState.None,
        undefined,
        { command: 'tricut.previewFix', title: 'Preview Min-Cut Fix' }
      )
    );
    const minCutGroup = new TricutTreeItem(
      `Min-Cut Actions (${cutItems.length})`,
      cutItems.length ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.None,
      cutItems
    );

    const findingItems = (this.data.findings ?? []).slice(0, 50).map((f) => {
      const hasPath = Boolean(f.file_path && f.file_path.trim());
      const fullPath = hasPath
        ? (path.isAbsolute(f.file_path) ? f.file_path : path.join(this.rootPath, f.file_path))
        : '';
      const title = this.lang === 'zh' && f.title_zh ? f.title_zh : f.title;
      return new TricutTreeItem(
        `[${(f.severity || 'info').toUpperCase()}] ${title}`,
        vscode.TreeItemCollapsibleState.None,
        undefined,
        hasPath
          ? {
              command: 'tricut.openFindingLocation',
              title: 'Open Finding',
              arguments: [fullPath, f.line ?? 1]
            }
          : { command: 'tricut.openConsole', title: 'Open Attack Graph' },
        hasPath ? `${path.basename(f.file_path)}:${f.line ?? 1}` : (f.rule_id || 'workspace')
      );
    });
    const findingsGroup = new TricutTreeItem(
      `Findings (${this.data.findings?.length ?? 0})`,
      findingItems.length ? vscode.TreeItemCollapsibleState.Expanded : vscode.TreeItemCollapsibleState.None,
      findingItems
    );

    return [summaryItem, minCutGroup, findingsGroup];
  }
}
