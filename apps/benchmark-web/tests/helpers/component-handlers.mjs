import fs from 'node:fs';
import path from 'node:path';
import {createRequire} from 'node:module';
import ts from 'typescript';
import React from 'react';
import {loadSource} from './render-source.mjs';

// Run real component handlers while controlling only React state and effects.
export function componentHarness(file, name, props) {
  const state=[]; let index=0;
  const hooks={...React,useEffect(){},useRef(value){return {current:value};},
    useState(initial){const at=index++;if(!(at in state))state[at]=typeof initial==='function'?initial():initial;
      return [state[at],value=>{state[at]=typeof value==='function'?value(state[at]):value;}];}};
  const module={exports:{}}; const native=createRequire(file);
  const localRequire=name=>{
    if(name==='react')return hooks;
    if(name.startsWith('.')){const base=path.resolve(path.dirname(file),name);
      const found=[base,base+'.ts',base+'.tsx'].find(p=>fs.existsSync(p)&&/\.tsx?$/.test(p));
      if(found)return loadSource(found);}
    return native(name);
  };
  const {outputText}=ts.transpileModule(fs.readFileSync(file,'utf8'),{fileName:file,
    compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022,
      jsx:ts.JsxEmit.ReactJSX,esModuleInterop:true}});
  new Function('require','module','exports',outputText)(localRequire,module,module.exports);
  return {render(){index=0;return module.exports[name](props);}};
}
export function nodes(tree){if(tree==null||typeof tree==='boolean')return [];
  if(Array.isArray(tree))return tree.flatMap(nodes);
  if(typeof tree!=='object')return [];
  return [tree,...nodes(tree.props?.children)];}
export function textOf(tree){if(tree==null||typeof tree==='boolean')return '';
  if(Array.isArray(tree))return tree.map(textOf).join('');
  if(typeof tree==='string'||typeof tree==='number')return String(tree);
  return textOf(tree.props?.children);}
