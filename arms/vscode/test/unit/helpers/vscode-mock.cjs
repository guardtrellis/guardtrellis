// A small stand-in for the `vscode` module: enough of the API for the extension to activate,
// run its commands and publish diagnostics in plain Node. Tests drive it through `state`.
'use strict';

class Disposable {
  constructor(callback = () => {}) {
    this.callback = callback;
  }

  dispose() {
    this.callback();
  }
}

class EventEmitter {
  constructor() {
    this.listeners = new Set();
    this.event = listener => {
      this.listeners.add(listener);
      return new Disposable(() => this.listeners.delete(listener));
    };
  }

  fire(value) {
    for (const listener of [...this.listeners]) {
      listener(value);
    }
  }

  dispose() {
    this.listeners.clear();
  }
}

class Uri {
  constructor(scheme, path, query = '') {
    this.scheme = scheme;
    this.path = path;
    this.query = query;
    this.fsPath = path;
  }

  static file(path) {
    return new Uri('file', path);
  }

  static from({ scheme, path = '', query = '' }) {
    return new Uri(scheme, path, query);
  }

  toString() {
    return `${this.scheme}://${this.path}${this.query ? `?${this.query}` : ''}`;
  }
}

class Position {
  constructor(line, character) {
    this.line = line;
    this.character = character;
  }
}

class Range {
  constructor(a, b, c, d) {
    if (typeof a === 'number') {
      this.start = new Position(a, b);
      this.end = new Position(c, d);
    } else {
      this.start = a;
      this.end = b;
    }
  }

  get isEmpty() {
    return this.start.line === this.end.line && this.start.character === this.end.character;
  }
}

class Selection extends Range {}

const DiagnosticSeverity = { Error: 0, Warning: 1, Information: 2, Hint: 3 };

class Diagnostic {
  constructor(range, message, severity = DiagnosticSeverity.Error) {
    this.range = range;
    this.message = message;
    this.severity = severity;
  }
}

class CancellationTokenSource {
  constructor() {
    const emitter = new EventEmitter();
    this.emitter = emitter;
    this.token = { isCancellationRequested: false, onCancellationRequested: emitter.event };
  }

  cancel() {
    this.token.isCancellationRequested = true;
    this.emitter.fire();
  }

  dispose() {}
}

class ThemeColor {
  constructor(id) {
    this.id = id;
  }
}

class TabInputText {
  constructor(uri) {
    this.uri = uri;
  }
}

function lineStarts(text) {
  const starts = [0];
  for (let index = 0; index < text.length; index++) {
    const unit = text[index];
    if (unit === '\r' && text[index + 1] === '\n') {
      starts.push(index + 2);
      index++;
    } else if (unit === '\n' || unit === '\r') {
      starts.push(index + 1);
    }
  }
  return starts;
}

let versions = 0;

/** A text document; `edit` replaces its text and bumps its version like a real edit. */
function createDocument({ uri, text = '', languageId = 'plaintext' }) {
  const document = {
    uri,
    languageId,
    version: ++versions,
    isClosed: false,
    eol: 1,
    text,
    getText(range) {
      if (!range) {
        return this.text;
      }
      return this.text.slice(this.offsetAt(range.start), this.offsetAt(range.end));
    },
    positionAt(offset) {
      const clamped = Math.max(0, Math.min(offset, this.text.length));
      const starts = lineStarts(this.text);
      let line = 0;
      while (line + 1 < starts.length && starts[line + 1] <= clamped) {
        line++;
      }
      return new Position(line, clamped - starts[line]);
    },
    offsetAt(position) {
      const starts = lineStarts(this.text);
      const line = Math.min(position.line, starts.length - 1);
      return Math.min(starts[line] + position.character, this.text.length);
    },
    edit(next) {
      this.text = next;
      this.version = ++versions;
    },
  };
  return document;
}

function createMock() {
  const state = {
    settings: {},
    commands: new Map(),
    executed: [],
    messages: [],
    replies: [],
    diagnostics: new Map(),
    collections: [],
    providers: new Map(),
    shownDocuments: [],
    quickPicks: [],
    statusItems: [],
    globalState: new Map(),
  };
  const events = {
    open: new EventEmitter(),
    close: new EventEmitter(),
    change: new EventEmitter(),
    save: new EventEmitter(),
    configuration: new EventEmitter(),
    trust: new EventEmitter(),
    activeEditor: new EventEmitter(),
    tabs: new EventEmitter(),
  };

  function message(kind) {
    return (text, ...rest) => {
      state.messages.push({ kind, text, rest });
      const reply = state.replies.shift();
      return Promise.resolve(typeof reply === 'function' ? reply(text, rest) : reply);
    };
  }

  const workspace = {
    workspaceFolders: [],
    isTrusted: true,
    textDocuments: [],
    getConfiguration(section) {
      const read = name => state.settings[`${section}.${name}`];
      return {
        get: (name, fallback) => read(name) ?? fallback,
        inspect: name => ({ key: `${section}.${name}`, globalValue: read(name) }),
        update: async (name, value) => {
          state.settings[`${section}.${name}`] = value;
        },
      };
    },
    getWorkspaceFolder(uri) {
      const nodePath = require('node:path');
      return (workspace.workspaceFolders ?? []).find(folder => {
        const child = nodePath.relative(folder.uri.fsPath, uri.fsPath);
        return uri.scheme === folder.uri.scheme && !child.startsWith('..') && !nodePath.isAbsolute(child);
      });
    },
    onDidOpenTextDocument: events.open.event,
    onDidCloseTextDocument: events.close.event,
    onDidChangeTextDocument: events.change.event,
    onDidSaveTextDocument: events.save.event,
    onDidChangeConfiguration: events.configuration.event,
    onDidGrantWorkspaceTrust: events.trust.event,
    registerTextDocumentContentProvider(scheme, provider) {
      state.providers.set(scheme, provider);
      return new Disposable(() => state.providers.delete(scheme));
    },
    async openTextDocument(uri) {
      const provider = state.providers.get(uri.scheme);
      const text = provider ? await provider.provideTextDocumentContent(uri) : '';
      return createDocument({ uri, text });
    },
  };

  const window = {
    createStatusBarItem(id, alignment, priority) {
      const item = { id, alignment, priority, text: '', tooltip: '', command: undefined, visible: false };
      item.show = () => { item.visible = true; };
      item.hide = () => { item.visible = false; };
      item.dispose = () => { item.visible = false; item.disposed = true; };
      state.statusItems.push(item);
      return item;
    },
    activeTextEditor: undefined,
    onDidChangeActiveTextEditor: events.activeEditor.event,
    tabGroups: { all: [], onDidChangeTabs: events.tabs.event, close: async () => true },
    showInformationMessage: message('information'),
    showWarningMessage: message('warning'),
    showErrorMessage: message('error'),
    async showQuickPick(items) {
      state.quickPicks.push(items);
      return state.replies.shift();
    },
    async showInputBox() {
      return state.replies.shift();
    },
    async showWorkspaceFolderPick() {
      return state.replies.shift();
    },
    async showTextDocument(document) {
      state.shownDocuments.push(document);
      return { document };
    },
    async withProgress(_options, task) {
      return task({ report() {} }, new CancellationTokenSource().token);
    },
  };

  const commands = {
    registerCommand(id, callback) {
      if (state.commands.has(id)) {
        throw new Error(`command ${id} registered twice`);
      }
      state.commands.set(id, callback);
      return new Disposable(() => state.commands.delete(id));
    },
    async executeCommand(id, ...args) {
      state.executed.push([id, ...args]);
      const callback = state.commands.get(id);
      return callback ? callback(...args) : undefined;
    },
  };

  const languages = {
    createDiagnosticCollection(name) {
      let disposed = false;
      const collection = {
        name,
        set: (uri, list) => state.diagnostics.set(uri.toString(), list),
        delete: uri => state.diagnostics.delete(uri.toString()),
        get: uri => state.diagnostics.get(uri.toString()),
        clear: () => {
          if (disposed) throw new Error('Cannot clear a disposed diagnostic collection');
          state.diagnostics.clear();
        },
        dispose: () => {
          disposed = true;
          state.diagnostics.clear();
        },
      };
      state.collections.push(collection);
      return collection;
    },
  };

  const clipboard = { text: '' };
  const api = {
    Disposable, EventEmitter, Uri, Position, Range, Selection, Diagnostic, DiagnosticSeverity,
    CancellationTokenSource, TabInputText, ThemeColor,
    StatusBarAlignment: { Left: 1, Right: 2 },
    UIKind: { Desktop: 1, Web: 2 },
    ProgressLocation: { SourceControl: 1, Window: 10, Notification: 15 },
    ViewColumn: { Active: -1, Beside: -2, One: 1 },
    ConfigurationTarget: { Global: 1, Workspace: 2, WorkspaceFolder: 3 },
    EndOfLine: { LF: 1, CRLF: 2 },
    workspace,
    window,
    commands,
    languages,
    env: {
      uiKind: 1,
      remoteName: undefined,
      clipboard: {
        readText: async () => clipboard.text,
        writeText: async text => { clipboard.text = text; },
      },
    },
  };

  function context(extensionPath) {
    return {
      extensionPath,
      subscriptions: [],
      asAbsolutePath: relative => require('node:path').join(extensionPath, relative),
      globalState: {
        get: (key, fallback) => (state.globalState.has(key) ? state.globalState.get(key) : fallback),
        update: async (key, value) => { state.globalState.set(key, value); },
        keys: () => [...state.globalState.keys()],
      },
    };
  }

  return { api, state, events, context, createDocument };
}

module.exports = { createMock, createDocument, Uri, Range, Position };
