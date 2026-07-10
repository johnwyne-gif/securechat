const API_URL = '/api';
const POLL_INTERVAL = 3000; // 3 seconds

// App State
const state = {
  token: localStorage.getItem('token'),
  userId: localStorage.getItem('userId'),
  username: localStorage.getItem('username'),
  privateKey: null,
  contacts: [],
  activeChat: null,
  sharedKeys: new Map() // userId -> shared AES key
};

// Redirect if not logged in
if (!state.token) {
  window.location.href = '/login.html';
}

// Initialize
init();

async function init() {
  // Load private key
  const privKeyB64 = localStorage.getItem(`privkey_${state.username}`);
  if (!privKeyB64) {
    alert('Session expired. Please login again.');
    window.location.href = '/login.html';
    return;
  }

  const privKeyRaw = Uint8Array.from(atob(privKeyB64), c => c.charCodeAt(0));
  state.privateKey = await crypto.subtle.importKey(
    'pkcs8', privKeyRaw,
    { name: 'ECDH', namedCurve: 'P-256' },
    true, ['deriveKey']
  );

  // Load contacts
  await loadContacts();
  
  // Start polling for new messages
  setInterval(pollMessages, POLL_INTERVAL);
}

// Logout
document.getElementById('logout-btn').onclick = () => {
  if (confirm('Are you sure you want to logout?')) {
    localStorage.clear();
    window.location.href = '/login.html';
  }
};

// API Helper
async function api(url, options = {}) {
  const res = await fetch(`${API_URL}${url}`, {
    ...options,
    headers: {
      'Content-Type': 'application/json',
      'Authorization': `Bearer ${state.token}`,
      ...options.headers
    }
  });
  return res.json();
}

// Load contacts
async function loadContacts() {
  const data = await api('/users/list');
  state.contacts = data.users || [];
  renderContacts();
}

function renderContacts() {
  const list = document.getElementById('contacts-list');
  const search = document.getElementById('search-users').value.toLowerCase();
  
  const filtered = state.contacts.filter(c => 
    c.username.toLowerCase().includes(search)
  );

  list.innerHTML = filtered.map(c => `
    <div class="contact-item p-3 hover:bg-slate-800 cursor-pointer border-b border-slate-800 flex items-center gap-3"
         data-userid="${c.id}" data-username="${c.username}" data-pubkey="${c.public_key}">
      <div class="w-10 h-10 rounded-full bg-gradient-to-br from-blue-500 to-purple-600 flex items-center justify-center font-bold">
        ${c.username[0].toUpperCase()}
      </div>
      <div>
        <p class="font-semibold">${c.username}</p>
        <p class="text-xs text-slate-400">🔒 Encrypted</p>
      </div>
    </div>
  `).join('');

  document.querySelectorAll('.contact-item').forEach(el => {
    el.onclick = () => selectContact(el.dataset);
  });
}

document.getElementById('search-users').oninput = renderContacts;

// Select contact
async function selectContact(data) {
  state.activeChat = {
    userId: parseInt(data.userid),
    username: data.username,
    publicKey: data.pubkey
  };

  // Derive shared key
  const theirPublicKey = await CryptoEngine.importPublicKey(data.pubkey);
  state.sharedKeys.set(data.userid, await CryptoEngine.deriveSharedKey(
    state.privateKey, theirPublicKey
  ));

  // Update UI
  document.getElementById('chat-username').textContent = data.username;
  document.getElementById('chat-avatar').textContent = data.username[0].toUpperCase();
  document.getElementById('message-input-area').classList.remove('hidden');

  // Load conversation
  await loadConversation();
}

// Load messages
async function loadConversation() {
  if (!state.activeChat) return;
  const data = await api(`/messages/conversation/${state.activeChat.userId}`);
  const messages = document.getElementById('messages');
  messages.innerHTML = '';

  for (const msg of data.messages || []) {
    await renderMessage(msg);
  }
  messages.scrollTop = messages.scrollHeight;
}

async function renderMessage(msg) {
  const messages = document.getElementById('messages');
  const sharedKey = state.sharedKeys.get(msg.sender_id === state.userId ? msg.recipient_id : msg.sender_id);
  
  try {
    const plaintext = await CryptoEngine.decryptMessage(sharedKey, msg.ciphertext, msg.iv);
    const isMine = msg.sender_id == state.userId;
    const time = new Date(msg.timestamp * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    
    messages.innerHTML += `
      <div class="flex ${isMine ? 'justify-end' : 'justify-start'}">
        <div class="${isMine ? 'msg-sent' : 'msg-received'} max-w-xs md:max-w-md px-4 py-2 rounded-2xl">
          <p class="break-words">${escapeHtml(plaintext)}</p>
          <p class="encrypted-badge mt-1">🔒 ${time}</p>
        </div>
      </div>
    `;
  } catch (err) {
    messages.innerHTML += `
      <div class="text-center text-red-400 text-sm">
        ⚠️ Failed to decrypt message
      </div>
    `;
  }
}

// Send message
document.getElementById('send-btn').onclick = sendMessage;
document.getElementById('message-input').onkeypress = (e) => {
  if (e.key === 'Enter') sendMessage();
};

async function sendMessage() {
  if (!state.activeChat) return;
  const input = document.getElementById('message-input');
  const text = input.value.trim();
  if (!text) return;

  try {
    const sharedKey = state.sharedKeys.get(state.activeChat.userId);
    const { ciphertext, iv } = await CryptoEngine.encryptMessage(sharedKey, text);

    await api('/messages/send', {
      method: 'POST',
      body: JSON.stringify({
        recipientId: state.activeChat.userId,
        ciphertext,
        iv
      })
    });

    input.value = '';
    await loadConversation();
  } catch (err) {
    alert('Failed to send: ' + err.message);
  }
}

// Poll for new messages
async function pollMessages() {
  if (!state.activeChat) return;
  // Simple refresh - in production, use IDs to fetch only new
  await loadConversation();
}

// File upload
document.getElementById('file-btn').onclick = () => {
  document.getElementById('file-input').click();
};

document.getElementById('file-input').onchange = async (e) => {
  const file = e.target.files[0];
  if (!file || !state.activeChat) return;

  try {
    const fileData = await file.arrayBuffer();
    const sharedKey = state.sharedKeys.get(state.activeChat.userId);
    
    // Encrypt file
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv }, sharedKey, fileData
    );

    // Send to server
    const formData = new FormData();
    formData.append('file', new Blob([encrypted]), file.name);
    formData.append('recipientId', state.activeChat.userId);
    formData.append('iv', btoa(String.fromCharCode(...iv)));

    const res = await fetch(`${API_URL}/files/upload`, {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${state.token}` },
      body: formData
    });

    const data = await res.json();
    if (data.success) {
      alert('✅ Encrypted file sent!');
    }
  } catch (err) {
    alert('File upload failed: ' + err.message);
  }
};

// Utility
function escapeHtml(text) {
  const div = document.createElement('div');
  div.textContent = text;
  return div.innerHTML;
}
