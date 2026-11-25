import { readFileSync, existsSync } from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import ts from "typescript";

// Render the current TSX sources without using a stale dist or starting a server.
// Only local source imports are transpiled; React and other packages stay real.
export function loadSource(filename, cache = new Map()) {
  if (cache.has(filename)) return cache.get(filename).exports;
  const sourceModule = { exports: {} };
  cache.set(filename, sourceModule);
  const nativeRequire = createRequire(filename);
  const localRequire = (specifier) => {
    if (specifier.startsWith(".")) {
      const base = path.resolve(path.dirname(filename), specifier);
      const source = [base, `${base}.ts`, `${base}.tsx`].find((item) => /\.tsx?$/.test(item) && existsSync(item));
      if (source) return loadSource(source, cache);
    }
    return nativeRequire(specifier);
  };
  const { outputText } = ts.transpileModule(readFileSync(filename, "utf8"), {
    fileName: filename,
    compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true },
  });
  new Function("require", "module", "exports", outputText)(localRequire, sourceModule, sourceModule.exports);
  return sourceModule.exports;
}
