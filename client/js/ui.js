'use strict';

const $ = (sel) => document.querySelector(sel);
const MAX_FILE_SIZE = 50 * 1024 * 1024;

export const ui = {
  // ── Screen switching ─────────────────────────────────────────────

  showAuth() {
    $('#auth-screen').style.display = 'flex';
    $('#contacts-screen').style.display = 'none';
    $('#chat-screen').style.display = 'none';
    $('#key-prompt-overlay').style.display = 'none';
  },

  showContacts(username) {
    $('#auth-screen').style.display = 'none';
    $('#contacts-screen').style.display = 'flex';
    $('#chat-screen').style.display = 'none';
    $('#key-prompt-overlay').style.display = 'none';
    $('#contacts-username').textContent = username;
    $('#contacts-list').innerHTML = '';
  },

  showChat(peerName) {
    $('#auth-screen').style.display = 'none';
    $('#contacts-screen').style.display = 'none';
    $('#chat-screen').style.display = 'flex';
    $('#key-prompt-overlay').style.display = 'none';
    $('#incoming-call').style.display = 'none';
    $('#call-status').style.display = 'none';
    $('#video-container').style.display = 'none';
    $('#chat-peer-name').textContent = peerName;
    $('#messages').innerHTML = '';
    $('#input-message').focus();
  },

  // ── Auth ──────────────────────────────────────────────────────────

  getAuthData() {
    return {
      username: $('#auth-username').value.trim(),
      password: $('#auth-password').value,
    };
  },

  clearAuthPassword() {
    $('#auth-password').value = '';
  },

  setAuthError(text) {
    const el = $('#auth-error');
    el.textContent = text;
    el.style.display = text ? 'block' : 'none';
  },

  setAuthSuccess(text) {
    const el = $('#auth-success');
    el.textContent = text;
    el.style.display = text ? 'block' : 'none';
  },

  // ── Contacts ──────────────────────────────────────────────────────

  setPeerStatus(online) {
    const el = $('#peer-status');
    el.textContent = online ? 'online' : 'offline';
    el.className = 'peer-status ' + (online ? 'online' : 'offline');
  },

  renderContacts(pairs, onSelect) {
    const list = $('#contacts-list');
    list.innerHTML = '';

    if (pairs.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'contacts-empty';
      empty.textContent = 'No conversations yet. Start a new one!';
      list.appendChild(empty);
      return;
    }

    for (const { peer } of pairs) {
      const item = document.createElement('div');
      item.className = 'contact-item';
      item.textContent = peer;
      item.addEventListener('click', () => onSelect(peer));
      list.appendChild(item);
    }
  },

  getNewChatPeer() {
    return $('#new-chat-peer').value.trim();
  },

  getNewChatKey() {
    return $('#new-chat-key').value;
  },

  clearNewChatInputs() {
    $('#new-chat-peer').value = '';
    $('#new-chat-key').value = '';
  },

  showContactsError(text) {
    const el = $('#contacts-error');
    el.textContent = text;
    el.style.display = text ? 'block' : 'none';
    if (text) setTimeout(() => { el.style.display = 'none'; }, 5000);
  },

  showKeyPrompt(peer, callback) {
    const overlay = $('#key-prompt-overlay');
    const label = $('#key-prompt-label');
    const input = $('#key-prompt-input');
    const btnOk = $('#key-prompt-ok');
    const btnCancel = $('#key-prompt-cancel');

    label.textContent = `Enter encryption key for chat with ${peer}:`;
    input.value = '';
    overlay.style.display = 'flex';
    input.focus();

    const cleanup = () => {
      overlay.style.display = 'none';
      btnOk.replaceWith(btnOk.cloneNode(true));
      btnCancel.replaceWith(btnCancel.cloneNode(true));
      input.replaceWith(input.cloneNode(true));
    };

    btnOk.addEventListener('click', () => {
      const key = input.value;
      cleanup();
      callback(key || null);
    });

    btnCancel.addEventListener('click', () => {
      cleanup();
      callback(null);
    });

    input.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        const key = input.value;
        cleanup();
        callback(key || null);
      }
      if (e.key === 'Escape') {
        cleanup();
        callback(null);
      }
    });
  },

  // ── Messages ─────────────────────────────────────────────────────

  addMessage({ sender, contentType, data, fileName, time, isMine }) {
    const container = $('#messages');
    const div = document.createElement('div');
    div.className = `message ${isMine ? 'sent' : 'received'}`;

    const header = document.createElement('div');
    header.className = 'msg-header';

    const nameSpan = document.createElement('span');
    nameSpan.className = 'msg-sender';
    nameSpan.textContent = sender;
    header.appendChild(nameSpan);

    const timeSpan = document.createElement('span');
    timeSpan.className = 'msg-time';
    timeSpan.textContent = time;
    header.appendChild(timeSpan);

    div.appendChild(header);

    const body = document.createElement('div');
    body.className = 'msg-body';

    if (contentType === 'text') {
      body.textContent = data;
    } else if (contentType === 'image') {
      const img = document.createElement('img');
      img.src = data;
      img.alt = fileName || 'image';
      img.className = 'msg-media';
      img.addEventListener('click', () => window.open(data, '_blank'));
      body.appendChild(img);
    } else if (contentType === 'video') {
      const video = document.createElement('video');
      video.src = data;
      video.controls = true;
      video.className = 'msg-media';
      video.preload = 'metadata';
      body.appendChild(video);
    } else if (contentType === 'audio') {
      const audio = document.createElement('audio');
      audio.src = data;
      audio.controls = true;
      audio.className = 'msg-media';
      audio.preload = 'metadata';
      body.appendChild(audio);
    }

    div.appendChild(body);
    container.appendChild(div);
    container.scrollTop = container.scrollHeight;
  },

  addSystemMessage(text) {
    const container = $('#messages');
    const div = document.createElement('div');
    div.className = 'message system';
    div.textContent = text;
    container.appendChild(div);
    container.scrollTop = container.scrollHeight;
  },

  addErrorMessage(text) {
    const container = $('#messages');
    const div = document.createElement('div');
    div.className = 'message error';
    div.textContent = text;
    container.appendChild(div);
    container.scrollTop = container.scrollHeight;
  },

  // ── Input ────────────────────────────────────────────────────────

  clearMessageInput() { $('#input-message').value = ''; },
  getMessageText() { return $('#input-message').value.trim(); },

  pickFile() {
    return new Promise((resolve) => {
      const input = document.createElement('input');
      input.type = 'file';
      input.accept = 'image/*,video/*';
      input.onchange = () => {
        const file = input.files[0];
        if (!file) { resolve(null); return; }
        if (file.size > MAX_FILE_SIZE) {
          this.addErrorMessage(`File too large: ${(file.size / 1024 / 1024).toFixed(1)} MB (max 50 MB)`);
          resolve(null);
          return;
        }
        resolve(file);
      };
      // Handle cancel (modern browsers fire 'cancel' event)
      input.addEventListener('cancel', () => resolve(null));
      input.click();
    });
  },

  // ── Bind events ──────────────────────────────────────────────────

  onRegister(cb)    { $('#btn-register').addEventListener('click', cb); },
  onLogin(cb)       { $('#btn-login').addEventListener('click', cb); },
  onNewChat(cb)     { $('#btn-new-chat').addEventListener('click', cb); },
  onBackToContacts(cb) { $('#btn-back').addEventListener('click', cb); },
  onLogout(cb)      { $('#btn-logout').addEventListener('click', cb); },

  onSendText(cb) {
    $('#btn-send').addEventListener('click', cb);
    $('#input-message').addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); cb(); }
    });
  },

  onSendFile(cb) { $('#btn-attach').addEventListener('click', cb); },

  // ── Voice recording UI ─────────────────────────────────────────

  showRecording() {
    $('#btn-voice').classList.add('recording');
    $('#recording-indicator').style.display = 'flex';
  },

  hideRecording() {
    $('#btn-voice').classList.remove('recording');
    $('#recording-indicator').style.display = 'none';
    $('#recording-time').textContent = '0:00';
  },

  updateRecordingTime(seconds) {
    const mins = Math.floor(seconds / 60);
    const secs = seconds % 60;
    $('#recording-time').textContent = `${mins}:${secs.toString().padStart(2, '0')}`;
  },

  // ── Call UI ──────────────────────────────────────────────────────

  showIncomingCall(callerName, isVideo) {
    $('#incoming-caller').textContent = callerName;
    $('#incoming-call-icon').textContent = isVideo ? '\u{1F4F9}' : '\u{1F4DE}';
    $('#incoming-call-label').textContent = isVideo ? 'Incoming video call' : 'Incoming voice call';
    $('#incoming-call').style.display = 'flex';
  },

  hideIncomingCall() {
    $('#incoming-call').style.display = 'none';
  },

  showCallStatus(isVideo) {
    $('#call-status').style.display = 'flex';
    $('#call-timer').textContent = '0:00';
    $('#btn-toggle-camera').style.display = isVideo ? 'inline-block' : 'none';
    $('#btn-toggle-mic').className = 'call-control-btn mic-on';
    if (isVideo) $('#btn-toggle-camera').className = 'call-control-btn cam-on';
  },

  hideCallStatus() {
    $('#call-status').style.display = 'none';
  },

  showVideoContainer(localStream) {
    const container = $('#video-container');
    container.style.display = 'block';
    $('#local-video').srcObject = localStream;
  },

  hideVideoContainer() {
    const container = $('#video-container');
    container.style.display = 'none';
    $('#local-video').srcObject = null;
    $('#remote-video').srcObject = null;
  },

  setRemoteVideoStream(stream) {
    $('#remote-video').srcObject = stream;
  },

  setMicStatus(muted) {
    $('#btn-toggle-mic').className = 'call-control-btn ' + (muted ? 'mic-off' : 'mic-on');
  },

  setCameraStatus(enabled) {
    $('#btn-toggle-camera').className = 'call-control-btn ' + (enabled ? 'cam-on' : 'cam-off');
  },

  updateCallTimer(seconds) {
    const mins = Math.floor(seconds / 60);
    const secs = seconds % 60;
    $('#call-timer').textContent = `${mins}:${secs.toString().padStart(2, '0')}`;
  },

  setCallButtonEnabled(enabled) {
    $('#btn-call').disabled = !enabled;
  },

  onCall(cb)          { $('#btn-call').addEventListener('click', cb); },
  onVideoCall(cb)     { $('#btn-video-call').addEventListener('click', cb); },
  onAcceptCall(cb)    { $('#btn-accept-call').addEventListener('click', cb); },
  onRejectCall(cb)    { $('#btn-reject-call').addEventListener('click', cb); },
  onEndCall(cb)       { $('#btn-end-call').addEventListener('click', cb); },
  onToggleMic(cb)     { $('#btn-toggle-mic').addEventListener('click', cb); },
  onToggleCamera(cb)  { $('#btn-toggle-camera').addEventListener('click', cb); },

  onVoiceRecord(onStart, onStop, onCancel) {
    const btn = $('#btn-voice');
    const cancelBtn = $('#btn-cancel-recording');

    btn.addEventListener('click', () => {
      if (btn.classList.contains('recording')) {
        onStop();
      } else {
        onStart();
      }
    });

    cancelBtn.addEventListener('click', () => {
      onCancel();
    });
  },
};
