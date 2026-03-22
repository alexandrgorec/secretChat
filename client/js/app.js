'use strict';

import { deriveKey, makeSalt, encrypt, decrypt, fileToBase64 } from './crypto.js';
import { ChatSocket } from './socket.js';
import { ui } from './ui.js';

const WS_URL = `ws${location.protocol === 'https:' ? 's' : ''}://${location.hostname || 'localhost'}:${location.port || '3000'}`;

// ── Init: ensure clean state on page load ────────────────────────────
ui.showAuth();

// ── State ────────────────────────────────────────────────────────────
let username = null;
let currentPeer = null;
let encryptionKey = null;      // AES key for current chat
let encryptionKeys = {};       // { peerName: encryptionKeyInputValue } — stored per session
let socket = null;

// ── Connect ──────────────────────────────────────────────────────────

socket = new ChatSocket(WS_URL, {
  onOpen() {},
  onClose() {
    // [M1 fix] Clear pending call state on disconnect
    if (pendingOffer) {
      pendingOffer = null;
      pendingOfferIsVideo = false;
      clearTimeout(callRingTimeout);
      callRingTimeout = null;
      ui.hideIncomingCall();
    }
  },

  onRegistered(msg) {
    ui.setAuthError('');
    ui.setAuthSuccess(`Registered as "${msg.username}". Now log in.`);
  },

  onLoggedIn(msg) {
    username = msg.username;
    ui.setAuthError('');
    ui.clearAuthPassword();
    ui.showContacts(username);
    socket.getPairs();
  },

  onKicked(msg) {
    username = null;
    encryptionKey = null;
    encryptionKeys = {};
    currentPeer = null;
    ui.showAuth();
    ui.setAuthError(msg.message);
  },

  onPairs(msg) {
    ui.renderContacts(msg.pairs, openExistingChat);
  },

  async onChatOpened(msg) {
    const peer = msg.peer;
    currentPeer = peer;
    const secret = encryptionKeys[peer];
    if (!secret) {
      ui.showContacts(username);
      ui.showContactsError(`No encryption key for ${peer}. Use "Start Chat" to enter a key.`);
      return;
    }

    const salt = makeSalt(msg.pairId);
    try {
      encryptionKey = await deriveKey(secret, salt);
    } catch {
      ui.showContacts(username);
      ui.showContactsError('Failed to derive encryption key');
      return;
    }

    // Delete raw passphrase after key derivation — keep only the CryptoKey
    delete encryptionKeys[peer];

    // Bail if user switched to a different chat during key derivation
    if (currentPeer !== peer) return;

    ui.showChat(peer);
    ui.setPeerStatus(msg.peerOnline);

    // Render history
    if (msg.history && msg.history.length > 0) {
      for (const histMsg of msg.history) {
        if (currentPeer !== peer) return;
        await receiveMessage(histMsg, true);
      }
      ui.addSystemMessage(`${msg.history.length} message(s) loaded`);
    }
  },

  async onEncrypted(msg) {
    await receiveMessage(msg, false);
  },

  onPeerOnline(msg) {
    if (msg.username === currentPeer) {
      ui.setPeerStatus(true);
      ui.addSystemMessage(`${msg.username} is online`);
    }
  },

  onPeerOffline(msg) {
    if (msg.username === currentPeer) {
      ui.setPeerStatus(false);
      ui.addSystemMessage(`${msg.username} went offline`);
    }
  },

  onError(message) {
    // Show error on whichever screen is active
    if (!username) {
      ui.setAuthError(message);
    } else if (currentPeer) {
      ui.addErrorMessage(`Server: ${message}`);
    } else {
      ui.showContactsError(message);
    }
  },
});

socket.connect();

// ── Register ─────────────────────────────────────────────────────────

ui.onRegister(() => {
  const { username: name, password } = ui.getAuthData();
  if (!name || !password) {
    ui.setAuthError('Fill in username and password');
    return;
  }
  ui.setAuthSuccess('');
  socket.register(name, password);
});

// ── Login ────────────────────────────────────────────────────────────

ui.onLogin(() => {
  const { username: name, password } = ui.getAuthData();
  if (!name || !password) {
    ui.setAuthError('Fill in username and password');
    return;
  }
  ui.setAuthSuccess('');
  socket.login(name, password);
});

// ── New chat ─────────────────────────────────────────────────────────

ui.onNewChat(() => {
  const peer = ui.getNewChatPeer();
  const key = ui.getNewChatKey();
  if (!peer || !key) return;

  encryptionKeys[peer] = key;
  ui.clearNewChatInputs();
  socket.openChat(peer);
});

// ── Open existing chat ───────────────────────────────────────────────

function openExistingChat(peer) {
  // If we already have a key cached for this peer, open directly
  if (encryptionKeys[peer]) {
    socket.openChat(peer);
    return;
  }

  // Show inline key prompt instead of window.prompt()
  ui.showKeyPrompt(peer, (key) => {
    if (!key) return;
    encryptionKeys[peer] = key;
    socket.openChat(peer);
  });
}

// ── Send text ────────────────────────────────────────────────────────

ui.onSendText(async () => {
  const text = ui.getMessageText();
  if (!text || !socket.connected || !encryptionKey) return;

  ui.clearMessageInput();

  try {
    const payload = await encrypt({ contentType: 'text', data: text }, encryptionKey);
    socket.sendEncrypted(payload);

    ui.addMessage({
      sender: username,
      contentType: 'text',
      data: text,
      time: now(),
      isMine: true,
    });
  } catch {
    ui.addErrorMessage('Encryption failed');
  }
});

// ── Send file ────────────────────────────────────────────────────────

ui.onSendFile(async () => {
  if (!socket.connected || !encryptionKey) return;

  const file = await ui.pickFile();
  if (!file) return;

  const contentType = file.type.startsWith('video/') ? 'video' : 'image';

  try {
    const dataUrl = await fileToBase64(file);
    const payload = await encrypt({ contentType, data: dataUrl, fileName: file.name }, encryptionKey);
    socket.sendEncrypted(payload);

    ui.addMessage({
      sender: username,
      contentType,
      data: dataUrl,
      fileName: file.name,
      time: now(),
      isMine: true,
    });
  } catch {
    ui.addErrorMessage('Failed to encrypt file');
  }
});

// ── Receive message ──────────────────────────────────────────────────

async function receiveMessage(msg, isHistory = false) {
  try {
    const plainObj = await decrypt(msg.payload, encryptionKey);

    if (!plainObj || !['text', 'image', 'video', 'audio'].includes(plainObj.contentType)) {
      if (!isHistory) ui.addErrorMessage(`Invalid message from ${msg.from}`);
      return;
    }
    if (plainObj.contentType === 'image') {
      if (!/^data:image\/(png|jpeg|gif|webp|bmp);base64,/.test(plainObj.data || '')) {
        if (!isHistory) ui.addErrorMessage(`Blocked unsafe image from ${msg.from}`);
        return;
      }
    }
    if (plainObj.contentType === 'video') {
      if (!/^data:video\/(mp4|webm|ogg);base64,/.test(plainObj.data || '')) {
        if (!isHistory) ui.addErrorMessage(`Invalid video from ${msg.from}`);
        return;
      }
    }
    if (plainObj.contentType === 'audio') {
      if (!/^data:audio\/(webm|ogg|mp4|mpeg|wav|mp4a-latm|aac|x-m4a);/.test(plainObj.data || '')) {
        if (!isHistory) ui.addErrorMessage(`Invalid audio from ${msg.from}`);
        return;
      }
    }

    ui.addMessage({
      sender: msg.from,
      contentType: plainObj.contentType,
      data: plainObj.data,
      fileName: plainObj.fileName,
      time: formatTimestamp(msg.timestamp),
      isMine: msg.from === username,
    });
  } catch {
    if (!isHistory) {
      ui.addErrorMessage(`Could not decrypt message from ${msg.from}`);
    }
  }
}

// ── Voice recording ──────────────────────────────────────────────────

let mediaRecorder = null;
let audioChunks = [];
let recordingTimer = null;
let recordingSeconds = 0;

ui.onVoiceRecord(
  // onStart
  async () => {
    if (!socket.connected || !encryptionKey) return;

    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    } catch (err) {
      ui.addErrorMessage(`Microphone access denied: ${err.message}`);
      return;
    }

    try {
      audioChunks = [];
      recordingSeconds = 0;

      // Pick a supported mime type (Safari doesn't support webm)
      const mimeType = ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4', 'audio/ogg', '']
        .find((t) => t === '' || MediaRecorder.isTypeSupported(t));

      mediaRecorder = mimeType
        ? new MediaRecorder(stream, { mimeType })
        : new MediaRecorder(stream);

      mediaRecorder.ondataavailable = (e) => {
        if (e.data.size > 0) audioChunks.push(e.data);
      };

      mediaRecorder.onstop = async () => {
        stream.getTracks().forEach((t) => t.stop());
        clearInterval(recordingTimer);
        ui.hideRecording();

        if (audioChunks.length === 0) return;

        const blob = new Blob(audioChunks, { type: mediaRecorder.mimeType });
        audioChunks = [];

        if (blob.size > 50 * 1024 * 1024) {
          ui.addErrorMessage('Voice message too large (max 50 MB)');
          return;
        }

        try {
          const dataUrl = await blobToBase64(blob);
          const payload = await encrypt(
            { contentType: 'audio', data: dataUrl, fileName: 'voice.webm' },
            encryptionKey
          );
          socket.sendEncrypted(payload);

          ui.addMessage({
            sender: username,
            contentType: 'audio',
            data: dataUrl,
            fileName: 'voice.webm',
            time: now(),
            isMine: true,
          });
        } catch {
          ui.addErrorMessage('Failed to encrypt voice message');
        }
      };

      mediaRecorder.start(250);
      ui.showRecording();

      recordingTimer = setInterval(() => {
        recordingSeconds++;
        ui.updateRecordingTime(recordingSeconds);
      }, 1000);
    } catch (err) {
      stream.getTracks().forEach((t) => t.stop());
      ui.addErrorMessage(`Recording failed: ${err.message}`);
    }
  },

  // onStop
  () => {
    if (mediaRecorder && mediaRecorder.state === 'recording') {
      mediaRecorder.stop();
    }
  },

  // onCancel
  () => {
    if (mediaRecorder && mediaRecorder.state === 'recording') {
      mediaRecorder.ondataavailable = null;
      mediaRecorder.onstop = () => {
        mediaRecorder.stream?.getTracks().forEach((t) => t.stop());
      };
      audioChunks = [];
      mediaRecorder.stop();
    }
    clearInterval(recordingTimer);
    ui.hideRecording();
  }
);

function blobToBase64(blob) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(reader.result);
    reader.onerror = () => reject(reader.error);
    reader.onabort = () => reject(new Error('Read aborted'));
    reader.readAsDataURL(blob);
  });
}

// ── WebRTC Audio/Video Calls ────────────────────────────────────────

let peerConnection = null;
let localStream = null;
let remoteAudio = null;
let callTimer = null;
let callRingTimeout = null;
let callSeconds = 0;
let inCall = false;
let callPending = false;       // [H2 fix] guards against double-click during getUserMedia
let isVideoCall = false;
let pendingOffer = null;
let pendingOfferIsVideo = false;
let iceCandidateBuffer = [];

const ICE_SERVERS = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun1.l.google.com:19302' },
];

const CALL_RING_TIMEOUT_MS = 45000;

// Socket handler for call signaling
socket._handlers.onCallSignal = async (msg) => {
  const { signal, from, payload } = msg;

  switch (signal) {
    case 'offer':
      await handleIncomingCall(from, payload);
      break;
    case 'answer':
      await handleCallAnswer(payload);
      break;
    case 'ice':
      await handleIceCandidate(payload);
      break;
    case 'call_end':
      endCall(from === 'system' ? 'Peer is offline' : `${from} ended the call`);
      break;
    case 'call_reject':
      endCall(`${from} rejected the call`);
      break;
  }
};

// Shared logic for starting a call (audio or video)
async function startCall(withVideo) {
  if (!currentPeer || !encryptionKey || !socket.connected || inCall || callPending) return;

  // Stop active recording before starting call
  if (mediaRecorder && mediaRecorder.state === 'recording') {
    mediaRecorder.ondataavailable = null;
    mediaRecorder.onstop = () => {
      mediaRecorder.stream?.getTracks().forEach((t) => t.stop());
    };
    audioChunks = [];
    mediaRecorder.stop();
    clearInterval(recordingTimer);
    ui.hideRecording();
  }

  callPending = true;
  const constraints = { audio: true };
  if (withVideo) constraints.video = { facingMode: 'user', width: { ideal: 640 }, height: { ideal: 480 } };

  try {
    localStream = await navigator.mediaDevices.getUserMedia(constraints);
  } catch (err) {
    callPending = false;
    ui.addErrorMessage(`Media access denied: ${err.message}`);
    return;
  }

  callPending = false;
  isVideoCall = withVideo;
  inCall = true;
  createPeerConnection();

  localStream.getTracks().forEach((track) => {
    peerConnection.addTrack(track, localStream);
  });

  try {
    const offer = await peerConnection.createOffer();
    await peerConnection.setLocalDescription(offer);

    // Encode call type in the encrypted payload so callee knows if it's video
    const encryptedPayload = await encrypt(
      { contentType: 'text', data: JSON.stringify({ sdp: offer, video: withVideo }) },
      encryptionKey
    );
    socket.sendCallSignal('offer', encryptedPayload);

    ui.showCallStatus(withVideo);
    if (withVideo) ui.showVideoContainer(localStream);
    ui.addSystemMessage(`Calling ${currentPeer}...`);

    callRingTimeout = setTimeout(() => {
      if (inCall && peerConnection && peerConnection.connectionState !== 'connected') {
        socket.sendCallSignal('call_end', null);
        endCall('No answer');
      }
    }, CALL_RING_TIMEOUT_MS);
  } catch (err) {
    endCall(`Call failed: ${err.message}`);
  }
}

// Audio call button
ui.onCall(() => startCall(false));

// Video call button
ui.onVideoCall(() => startCall(true));

// Handle incoming call
async function handleIncomingCall(from, encryptedPayload) {
  if (inCall || from !== currentPeer || !encryptionKey) {
    socket.sendCallSignal('call_reject', null);
    return;
  }

  let offerData;
  try {
    const decrypted = await decrypt(encryptedPayload, encryptionKey);
    offerData = JSON.parse(decrypted.data);
  } catch {
    socket.sendCallSignal('call_reject', null);
    ui.addErrorMessage('Failed to decrypt call signal');
    return;
  }

  // Support both formats: { sdp, video } or raw SDP (backward compat)
  if (offerData.sdp) {
    pendingOffer = offerData.sdp;
    pendingOfferIsVideo = !!offerData.video;
  } else {
    pendingOffer = offerData;
    pendingOfferIsVideo = false;
  }

  ui.showIncomingCall(from, pendingOfferIsVideo);

  callRingTimeout = setTimeout(() => {
    if (pendingOffer) {
      pendingOffer = null;
      pendingOfferIsVideo = false;
      ui.hideIncomingCall();
      socket.sendCallSignal('call_reject', null);
      ui.addSystemMessage('Missed call from ' + from);
    }
  }, CALL_RING_TIMEOUT_MS);
}

// Accept call
ui.onAcceptCall(async () => {
  if (inCall || callPending) return;

  clearTimeout(callRingTimeout);
  callRingTimeout = null;
  ui.hideIncomingCall();

  const offer = pendingOffer;
  const withVideo = pendingOfferIsVideo;
  pendingOffer = null;
  pendingOfferIsVideo = false;

  if (!offer || !encryptionKey) return;

  callPending = true;
  const constraints = { audio: true };
  if (withVideo) constraints.video = { facingMode: 'user', width: { ideal: 640 }, height: { ideal: 480 } };

  try {
    localStream = await navigator.mediaDevices.getUserMedia(constraints);
  } catch (err) {
    callPending = false;
    socket.sendCallSignal('call_reject', null);
    ui.addErrorMessage(`Media access denied: ${err.message}`);
    return;
  }

  callPending = false;
  isVideoCall = withVideo;
  inCall = true;
  createPeerConnection();

  localStream.getTracks().forEach((track) => {
    peerConnection.addTrack(track, localStream);
  });

  try {
    await peerConnection.setRemoteDescription(new RTCSessionDescription(offer));

    for (const c of iceCandidateBuffer) {
      try { await peerConnection.addIceCandidate(new RTCIceCandidate(c)); } catch { /* non-fatal */ }
    }
    iceCandidateBuffer = [];

    const answer = await peerConnection.createAnswer();
    await peerConnection.setLocalDescription(answer);

    const encryptedPayload = await encrypt(
      { contentType: 'text', data: JSON.stringify(answer) },
      encryptionKey
    );
    socket.sendCallSignal('answer', encryptedPayload);

    ui.showCallStatus(withVideo);
    if (withVideo) ui.showVideoContainer(localStream);
    startCallTimer();
    ui.addSystemMessage('Call connected');
  } catch (err) {
    endCall(`Call failed: ${err.message}`);
  }
});

// Reject call
ui.onRejectCall(() => {
  clearTimeout(callRingTimeout);
  callRingTimeout = null;
  ui.hideIncomingCall();
  pendingOffer = null;
  pendingOfferIsVideo = false;
  socket.sendCallSignal('call_reject', null);
});

// End call
ui.onEndCall(() => {
  socket.sendCallSignal('call_end', null);
  endCall('Call ended');
});

// Toggle microphone
ui.onToggleMic(() => {
  if (!localStream) return;
  const audioTrack = localStream.getAudioTracks()[0];
  if (!audioTrack) return;
  audioTrack.enabled = !audioTrack.enabled;
  ui.setMicStatus(!audioTrack.enabled);
});

// Toggle camera
ui.onToggleCamera(() => {
  if (!localStream) return;
  const videoTrack = localStream.getVideoTracks()[0];
  if (!videoTrack) {
    ui.addSystemMessage('No camera available');
    return;
  }
  videoTrack.enabled = !videoTrack.enabled;
  ui.setCameraStatus(videoTrack.enabled);
});

// Handle SDP answer
async function handleCallAnswer(encryptedPayload) {
  if (!peerConnection || !encryptionKey) return;

  clearTimeout(callRingTimeout);
  callRingTimeout = null;

  try {
    const decrypted = await decrypt(encryptedPayload, encryptionKey);
    const answer = JSON.parse(decrypted.data);
    await peerConnection.setRemoteDescription(new RTCSessionDescription(answer));

    for (const c of iceCandidateBuffer) {
      try { await peerConnection.addIceCandidate(new RTCIceCandidate(c)); } catch { /* non-fatal */ }
    }
    iceCandidateBuffer = [];

    startCallTimer();
    ui.addSystemMessage('Call connected');
  } catch {
    endCall('Failed to establish call');
  }
}

// Handle ICE candidate
async function handleIceCandidate(encryptedPayload) {
  if (!peerConnection || !encryptionKey) return;

  try {
    const decrypted = await decrypt(encryptedPayload, encryptionKey);
    const candidate = JSON.parse(decrypted.data);

    if (!peerConnection.remoteDescription) {
      iceCandidateBuffer.push(candidate);
    } else {
      await peerConnection.addIceCandidate(new RTCIceCandidate(candidate));
    }
  } catch {
    // Non-fatal
  }
}

// Create RTCPeerConnection
function createPeerConnection() {
  iceCandidateBuffer = [];
  peerConnection = new RTCPeerConnection({ iceServers: ICE_SERVERS });

  peerConnection.onicecandidate = async (event) => {
    if (event.candidate && encryptionKey) {
      try {
        const encryptedPayload = await encrypt(
          { contentType: 'text', data: JSON.stringify(event.candidate) },
          encryptionKey
        );
        socket.sendCallSignal('ice', encryptedPayload);
      } catch {
        // Non-fatal
      }
    }
  };

  peerConnection.ontrack = (event) => {
    const stream = event.streams[0];

    // [H3 fix] Detect track kind instead of relying on local isVideoCall flag
    if (event.track.kind === 'video') {
      ui.setRemoteVideoStream(stream);
      // Show video container if not already visible (peer sent video)
      if (!isVideoCall) {
        isVideoCall = true;
        ui.showVideoContainer(localStream);
        ui.showCallStatus(true);
      }
      return;
    }

    // [H1 fix] For video calls, the <video> element handles audio too — skip Audio element
    if (isVideoCall) return;

    // Audio-only call: use separate Audio element
    if (remoteAudio) {
      remoteAudio.pause();
      remoteAudio.srcObject = null;
    }
    remoteAudio = new Audio();
    remoteAudio.srcObject = stream;
    remoteAudio.play().catch(() => {
      ui.addSystemMessage('Tap to enable audio playback');
    });
  };

  peerConnection.onconnectionstatechange = () => {
    if (!peerConnection) return;
    if (peerConnection.connectionState === 'disconnected' ||
        peerConnection.connectionState === 'failed') {
      endCall('Connection lost');
    }
  };
}

// Cleanup call state
function endCall(reason) {
  if (!inCall && !peerConnection && !pendingOffer) return;

  // [M2 fix] Release video element srcObjects before closing peerConnection
  ui.hideVideoContainer();

  if (peerConnection) {
    peerConnection.close();
    peerConnection = null;
  }
  if (localStream) {
    localStream.getTracks().forEach((t) => t.stop());
    localStream = null;
  }
  if (remoteAudio) {
    remoteAudio.pause();
    remoteAudio.srcObject = null;
    remoteAudio = null;
  }
  clearInterval(callTimer);
  clearTimeout(callRingTimeout);
  callTimer = null;
  callRingTimeout = null;
  callSeconds = 0;
  inCall = false;
  callPending = false;
  isVideoCall = false;
  pendingOffer = null;
  pendingOfferIsVideo = false;
  iceCandidateBuffer = [];

  ui.hideIncomingCall();
  ui.hideCallStatus();

  if (reason && currentPeer) {
    ui.addSystemMessage(reason);
  }
}

function startCallTimer() {
  callSeconds = 0;
  clearInterval(callTimer);
  callTimer = setInterval(() => {
    callSeconds++;
    ui.updateCallTimer(callSeconds);
  }, 1000);
}

// ── Back to contacts ─────────────────────────────────────────────────

ui.onBackToContacts(() => {
  // End active call
  if (inCall) {
    socket.sendCallSignal('call_end', null);
    endCall(null);
  }
  // Stop any active recording
  if (mediaRecorder && mediaRecorder.state === 'recording') {
    mediaRecorder.ondataavailable = null;
    mediaRecorder.onstop = () => {
      mediaRecorder.stream?.getTracks().forEach((t) => t.stop());
    };
    audioChunks = [];
    mediaRecorder.stop();
    clearInterval(recordingTimer);
    ui.hideRecording();
  }
  currentPeer = null;
  encryptionKey = null;
  ui.showContacts(username);
  socket.getPairs();
});

// ── Logout ───────────────────────────────────────────────────────────

ui.onLogout(() => {
  if (inCall) {
    socket.sendCallSignal('call_end', null);
    endCall(null);
  }
  socket.disconnect();
  username = null;
  encryptionKey = null;
  encryptionKeys = {};
  currentPeer = null;
  ui.showAuth();
  // Reconnect socket for next login
  socket.connect();
});

// ── Helpers ──────────────────────────────────────────────────────────

function now() {
  return new Date().toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
}

function formatTimestamp(ts) {
  return new Date(ts).toLocaleTimeString('ru-RU', { hour: '2-digit', minute: '2-digit' });
}
