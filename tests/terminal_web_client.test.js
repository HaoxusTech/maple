'use strict';

// Run the shipped browser client against native API doubles, without UI clicks.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

let terminal, socket, observer;
let proposed = {cols: 900, rows: 2};
class Terminal {
  constructor(options) { this.options = options; this.cols = 80; this.rows = 24; terminal = this; }
  loadAddon() {}
  open() {}
  resize(cols, rows) { this.cols = cols; this.rows = rows; }
  onData(callback) { this.data = callback; }
  onBinary(callback) { this.binary = callback; }
  focus() {}
  write() {}
}
class WebSocket {
  static OPEN = 1;
  constructor() { this.readyState = WebSocket.OPEN; this.sent = []; socket = this; }
  send(data) { this.sent.push(data); }
  close() { this.readyState = 3; }
}
class ResizeObserver {
  constructor(callback) { observer = callback; }
  observe() {}
}
const status = {};
const context = {
  document: {getElementById: id => id === 'status' ? status : {}},
  window: {location: {hash: '#' + 'a'.repeat(43), pathname: '/terminal/owner', href: 'https://terminal.example/terminal/owner'}},
  history: {replaceState() {}}, Terminal, WebSocket, ResizeObserver,
  FitAddon: {FitAddon: class { proposeDimensions() { return proposed; } }},
  URL, TextEncoder, Uint8Array,
};
vm.runInNewContext(fs.readFileSync('maple/terminal_web/terminal.js', 'utf8'), context);
socket.onopen();
assert.deepEqual(JSON.parse(socket.sent[0]), {grant: 'a'.repeat(43), columns: 500, rows: 5});
assert.equal(terminal.cols, 500);
assert.equal(terminal.rows, 5);

// A resize after the handshake but before ready must be sent when attachment completes.
proposed = {cols: 107, rows: 31};
observer();
assert.equal(socket.sent.length, 1);
socket.onmessage({data: JSON.stringify({type: 'ready'})});
assert.deepEqual(JSON.parse(socket.sent[1]), {type: 'resize', columns: 107, rows: 31});
proposed = {cols: 12, rows: 400};
observer();
assert.deepEqual(JSON.parse(socket.sent[2]), {type: 'resize', columns: 20, rows: 200});
assert.equal(terminal.cols, 20);
assert.equal(terminal.rows, 200);

// A multibyte paste larger than the server frame limit must retain exact bytes.
const text = 'Hello 🌲'.repeat(20000);
const expected = Buffer.from(text, 'utf8');
terminal.data(text);
const frames = socket.sent.slice(3);
assert.ok(frames.length > 1);
assert.ok(frames.every(frame => frame.length > 0 && frame.length <= 16384));
assert.deepEqual(Buffer.concat(frames.map(frame => Buffer.from(frame))), expected);
const before = socket.sent.length;
const binary = '\x00\xff'.repeat(40000);
terminal.binary(binary);
assert.deepEqual(Buffer.concat(socket.sent.slice(before).map(frame => Buffer.from(frame))), Buffer.from(binary, 'latin1'));
socket.onclose();
const closed = socket.sent.length;
terminal.data('not sent');
assert.equal(socket.sent.length, closed);
assert.equal(terminal.options.disableStdin, true);
