'use strict';

// ── WebSocket Client ─────────────────────────────────────────────────
// Manages connection, auto-reconnect, and message dispatch.

const RECONNECT_BASE_MS = 1000;
const RECONNECT_MAX_MS = 15000;

export class ChatSocket {
  /**
   * @param {string} url
   * @param {object} handlers
   */
  constructor(url, handlers) {
    this._url = url;
    this._handlers = handlers;
    this._ws = null;
    this._reconnectAttempt = 0;
    this._reconnectTimer = null;
    this._intentionalClose = false;
  }

  connect() {
    this._intentionalClose = false;
    this._createSocket();
  }

  disconnect() {
    this._intentionalClose = true;
    clearTimeout(this._reconnectTimer);
    if (this._ws) {
      this._ws.close(1000, 'User disconnect');
      this._ws = null;
    }
  }

  get connected() {
    return this._ws !== null && this._ws.readyState === WebSocket.OPEN;
  }

  // ── API methods ────────────────────────────────────────────────────

  register(username, password) {
    this._send({ type: 'register', username, password });
  }

  login(username, password) {
    this._send({ type: 'login', username, password });
  }

  getPairs() {
    this._send({ type: 'get_pairs' });
  }

  openChat(peerName) {
    this._send({ type: 'open_chat', peerName });
  }

  sendEncrypted(payload) {
    this._send({ type: 'encrypted', payload });
  }

  sendCallSignal(signal, payload) {
    this._send({ type: 'call_signal', signal, payload: payload || null });
  }

  // ── Internal ─────────────────────────────────────────────────────

  _createSocket() {
    if (this._ws) {
      this._ws.onopen = null;
      this._ws.onclose = null;
      this._ws.onmessage = null;
      this._ws.onerror = null;
      this._ws.close();
    }

    this._ws = new WebSocket(this._url);

    this._ws.onopen = () => {
      this._reconnectAttempt = 0;
      this._handlers.onOpen?.();
    };

    this._ws.onclose = () => {
      this._handlers.onClose?.();
      if (!this._intentionalClose) {
        this._scheduleReconnect();
      }
    };

    this._ws.onerror = () => {};

    this._ws.onmessage = (event) => {
      let msg;
      try {
        msg = JSON.parse(event.data);
      } catch {
        return;
      }
      this._dispatch(msg);
    };
  }

  _dispatch(msg) {
    let result;
    switch (msg.type) {
      case 'registered':
        result = this._handlers.onRegistered?.(msg);
        break;
      case 'logged_in':
        result = this._handlers.onLoggedIn?.(msg);
        break;
      case 'kicked':
        result = this._handlers.onKicked?.(msg);
        break;
      case 'pairs':
        result = this._handlers.onPairs?.(msg);
        break;
      case 'chat_opened':
        result = this._handlers.onChatOpened?.(msg);
        break;
      case 'encrypted':
        result = this._handlers.onEncrypted?.(msg);
        break;
      case 'peer_online':
        result = this._handlers.onPeerOnline?.(msg);
        break;
      case 'peer_offline':
        result = this._handlers.onPeerOffline?.(msg);
        break;
      case 'call_signal':
        result = this._handlers.onCallSignal?.(msg);
        break;
      case 'error':
        result = this._handlers.onError?.(msg.message);
        break;
    }
    // Catch unhandled rejections from async handlers
    if (result && typeof result.catch === 'function') {
      result.catch(() => {});
    }
  }

  _send(data) {
    if (this._ws && this._ws.readyState === WebSocket.OPEN) {
      this._ws.send(JSON.stringify(data));
    }
  }

  _scheduleReconnect() {
    clearTimeout(this._reconnectTimer);
    const delay = Math.min(
      RECONNECT_BASE_MS * Math.pow(2, this._reconnectAttempt),
      RECONNECT_MAX_MS
    );
    this._reconnectAttempt++;
    this._reconnectTimer = setTimeout(() => this._createSocket(), delay);
  }
}
