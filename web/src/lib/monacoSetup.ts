// One Monaco setup for every editor (workflow editor, mapping studio). Monaco runs from the
// bundle (no CDN): SOC networks are often closed, and the CSP allows only 'self'.
import { loader } from "@monaco-editor/react";
import * as monaco from "monaco-editor/esm/vs/editor/editor.api";
import "monaco-editor/esm/vs/basic-languages/yaml/yaml.contribution";
// editor.api is the bare editor: the suggest widget is added for completion (secrets, model paths)
import "monaco-editor/esm/vs/editor/contrib/suggest/browser/suggestController.js";
import editorWorker from "monaco-editor/esm/vs/editor/editor.worker?worker";

self.MonacoEnvironment = { getWorker: () => new editorWorker() };
loader.config({ monaco });
monaco.editor.defineTheme("soar-dark", {
  base: "vs-dark", inherit: true, rules: [{ token: "type", foreground: "a5adff" }, { token: "string", foreground: "9ece6a" }, { token: "number", foreground: "ff9e64" }],
  colors: { "editor.background": "#111316", "editorGutter.background": "#111316", "editor.lineHighlightBackground": "#171a1e", "editorLineNumber.foreground": "#525963", "editor.selectionBackground": "#7c86ff40" },
});
monaco.editor.defineTheme("soar-light", {
  base: "vs", inherit: true, rules: [],
  colors: { "editor.background": "#ffffff", "editorGutter.background": "#ffffff", "editor.lineHighlightBackground": "#f6f7f9", "editor.selectionBackground": "#4f56d630" },
});

export const editorOptions = {
  minimap: { enabled: false }, fontSize: 12.5, fontFamily: "'JetBrains Mono Variable', ui-monospace, monospace", tabSize: 2,
  scrollBeyondLastLine: false, padding: { top: 12 }, renderLineHighlight: "line" as const, smoothScrolling: true,
};

export { monaco };
