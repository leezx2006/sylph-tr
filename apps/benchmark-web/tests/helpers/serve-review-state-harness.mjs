import {createServer} from 'vite';
import react from '@vitejs/plugin-react';
const server=await createServer({configFile:false,cacheDir:'../../artifacts/review-edit-state-20260913/vite-cache',plugins:[react()],server:{host:'127.0.0.1',port:8799,strictPort:true}});
await server.listen();
console.log('Isolated fixture: http://127.0.0.1:8799/tests/helpers/review-state-harness.html');
