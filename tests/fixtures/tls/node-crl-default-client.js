'use strict';
const tls = require('node:tls');
const socket = tls.connect({host: '127.0.0.1', port: Number(process.argv[2]), servername: 'localhost'}, () => {
  console.log('RESULT ok');
  socket.resume();
});
socket.on('error', (error) => console.log('RESULT ' + error.message));
socket.on('close', () => socket.destroy());
