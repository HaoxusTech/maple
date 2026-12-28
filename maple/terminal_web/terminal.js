'use strict';

const status = document.getElementById('status');
const grant = window.location.hash.slice(1);
try { history.replaceState(null, '', window.location.pathname); } catch (_) { /* Sandboxed origins may deny it. */ }
const session = window.location.pathname.split('/').pop();

if (!/^[A-Za-z0-9_-]{43}$/.test(grant) || !/^[A-Za-z0-9_-]{1,128}$/.test(session)) {
  status.textContent = 'Open the live session again from Slack.';
} else {
  const terminal = new Terminal({cursorBlink: true, disableStdin: true});
  const fit = new FitAddon.FitAddon();
  terminal.loadAddon(fit);
  const container = document.getElementById('terminal');
  terminal.open(container);
  const dimensions = () => ({columns: terminal.cols, rows: terminal.rows});
  const fitTerminal = () => {
    const proposed = fit.proposeDimensions();
    if (!proposed) return;
    const columns = Math.max(20, Math.min(500, proposed.cols));
    const rows = Math.max(5, Math.min(200, proposed.rows));
    if (terminal.cols !== columns || terminal.rows !== rows) terminal.resize(columns, rows);
  };
  fitTerminal();
  const url = new URL('/terminal-ws/' + encodeURIComponent(session), window.location.href);
  url.protocol = url.protocol === 'https:' ? 'wss:' : 'ws:';
  const socket = new WebSocket(url);
  socket.binaryType = 'arraybuffer';
  let ready = false;
  socket.onopen = () => socket.send(JSON.stringify({grant, ...dimensions()}));
  socket.onmessage = event => {
    if (typeof event.data !== 'string') { terminal.write(new Uint8Array(event.data)); return; }
    let message;
    try { message = JSON.parse(event.data); } catch (_) { socket.close(); return; }
    if (message.type === 'ready') {
      ready = true;
      // The pane may have changed size while the native session was attaching.
      socket.send(JSON.stringify({type: 'resize', ...dimensions()}));
      terminal.options.disableStdin = false;
      status.textContent = 'Live terminal';
      terminal.focus();
    }
  };
  const sendInput = data => {
    if (!ready || socket.readyState !== WebSocket.OPEN) return;
    // The server accepts frames up to 64 KiB. Preserve byte order for large pastes.
    for (let offset = 0; offset < data.length; offset += 16384) socket.send(data.slice(offset, offset + 16384));
  };
  terminal.onData(data => sendInput(new TextEncoder().encode(data)));
  terminal.onBinary(data => sendInput(Uint8Array.from(data, c => c.charCodeAt(0))));
  const resize = () => {
    fitTerminal();
    if (ready && socket.readyState === WebSocket.OPEN) socket.send(JSON.stringify({type: 'resize', ...dimensions()}));
  };
  new ResizeObserver(resize).observe(container);
  socket.onclose = () => {
    ready = false;
    terminal.options.disableStdin = true;
    status.textContent = 'Disconnected. Open the live session again from Slack.';
  };
}
