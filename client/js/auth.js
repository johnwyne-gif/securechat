const API_URL = '/api';

document.getElementById('show-register').onclick = (e) => {
  e.preventDefault();
  document.getElementById('auth-forms').classList.add('hidden');
  document.getElementById('register-forms').classList.remove('hidden');
};

document.getElementById('show-login').onclick = (e) => {
  e.preventDefault();
  document.getElementById('register-forms').classList.add('hidden');
  document.getElementById('auth-forms').classList.remove('hidden');
};

function setStatus(msg, isError = false) {
  const el = document.getElementById('status');
  el.textContent = msg;
  el.className = `mt-4 text-center text-sm ${isError ? 'text-red-400' : 'text-green-400'}`;
}

// Register
document.getElementById('register-form').onsubmit = async (e) => {
  e.preventDefault();
  const username = document.getElementById('register-username').value;
  const password = document.getElementById('register-password').value;

  try {
    setStatus('Generating encryption keys...');
    
    // Generate key pair
    const keyPair = await CryptoEngine.generateKeyPair();
    const publicKeyB64 = await CryptoEngine.exportPublicKey(keyPair.publicKey);

    // Store private key locally
    const privateKeyRaw = await crypto.subtle.exportKey('pkcs8', keyPair.privateKey);
    const privateKeyB64 = btoa(String.fromCharCode(...new Uint8Array(privateKeyRaw)));
    localStorage.setItem(`privkey_${username}`, privateKeyB64);

    setStatus('Creating account...');
    const res = await fetch(`${API_URL}/users/register`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password, publicKey: publicKeyB64 })
    });

    const data = await res.json();
    if (data.success) {
      localStorage.setItem('token', data.token);
      localStorage.setItem('userId', data.userId);
      localStorage.setItem('username', data.username);
      window.location.href = '/index.html';
    } else {
      setStatus(data.error || 'Registration failed', true);
    }
  } catch (err) {
    setStatus('Error: ' + err.message, true);
  }
};

// Login
document.getElementById('login-form').onsubmit = async (e) => {
  e.preventDefault();
  const username = document.getElementById('login-username').value;
  const password = document.getElementById('login-password').value;

  try {
    setStatus('Logging in...');
    const res = await fetch(`${API_URL}/users/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });

    const data = await res.json();
    if (data.success) {
      localStorage.setItem('token', data.token);
      localStorage.setItem('userId', data.userId);
      localStorage.setItem('username', data.username);
      window.location.href = '/index.html';
    } else {
      setStatus(data.error || 'Login failed', true);
    }
  } catch (err) {
    setStatus('Error: ' + err.message, true);
  }
};
